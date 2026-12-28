//! The unprivileged mm_struct slab-stride probe (`libghostlock.so
//! --probe-stride`) driven by the interactive CLI: spawn, parse the `[stride]`
//! evidence lines, and turn them into the app's recommendation shape.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use regex::Regex;
use serde::Serialize;

use crate::error::{ExtractError, Result};

/// One candidate from the probe's evidence table.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct StrideCandidate {
    pub value: u32,
    /// Rounds whose leaked offset is divisible by this stride.
    pub votes: u32,
    /// Nonzero-offset rounds: the denominator shown next to `votes`.
    pub samples: u32,
    /// ORDER3_SIZE / value.
    pub objects_per_slab: u32,
}

/// The probe's evidence table (`[stride]` lines).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrideProbe {
    pub candidates: Vec<StrideCandidate>,
    pub rounds: u32,
    pub samples: u32,
    pub gcd: u64,
    pub decided: bool,
}

/// How strong the stride evidence is (mirrors the app's `StrideEvidenceLevel`).
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StrideEvidenceLevel {
    Confirmed,
    Consistent,
    Mixed,
    Insufficient,
}

/// Why the recommendation is what it is (mirrors the app's `StrideReason`).
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StrideReason {
    ConfirmedAgree { samples: u32 },
    ConfirmedOnly { samples: u32 },
    Agree { samples: u32 },
    Partial { matches: u32, samples: u32, runner_up: u32 },
    Tie,
    Single { samples: u32 },
}

#[derive(Clone, Debug)]
pub struct StrideRecommendation {
    pub level: StrideEvidenceLevel,
    pub recommended_value: Option<u32>,
    pub confirmed_value: Option<u32>,
    pub samples: u32,
    pub rounds: u32,
    pub gcd: u64,
    pub reason: StrideReason,
}

/// The `probe` payload carried by the interactive `stride` question.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct StrideQuestionProbe {
    pub candidates: Vec<StrideCandidate>,
    pub rounds: u32,
    pub samples: u32,
    pub gcd: u64,
    pub decided: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confirmed: Option<u32>,
    pub level: StrideEvidenceLevel,
    pub reason: StrideReason,
}

impl StrideQuestionProbe {
    pub fn from_probe(probe: &StrideProbe, confirmed: Option<u32>) -> Self {
        let recommendation = recommend_stride(probe, confirmed);
        Self {
            candidates: probe.candidates.clone(),
            rounds: probe.rounds,
            samples: probe.samples,
            gcd: probe.gcd,
            decided: probe.decided,
            recommended: recommendation.recommended_value,
            confirmed: recommendation.confirmed_value,
            level: recommendation.level,
            reason: recommendation.reason,
        }
    }
}

/// Parse the probe's `[stride]` candidate/summary lines (same regexes as the
/// app's `parseStrideProbe`). `None` when no candidate was reported.
pub fn parse_probe_output(lines: &[String]) -> Option<StrideProbe> {
    let candidate_re = Regex::new(
        r"\[stride\] candidate value=(\d+) votes=(\d+)/(\d+) objects=(\d+)",
    )
    .expect("candidate regex");
    let summary_re = Regex::new(
        r"\[stride\] summary rounds=(\d+) samples=(\d+) gcd=0x([0-9a-fA-F]+) candidates=\d+ decided=(\d+)",
    )
    .expect("summary regex");
    let mut candidates = Vec::new();
    let mut rounds = 0u32;
    let mut samples = 0u32;
    let mut gcd = 0u64;
    let mut decided = false;
    for line in lines {
        if let Some(matches) = candidate_re.captures(line) {
            let value = matches[1].parse::<u32>().ok()?;
            let votes = matches[2].parse::<u32>().ok()?;
            let candidate_samples = matches[3].parse::<u32>().ok()?;
            let objects_per_slab = matches[4].parse::<u32>().ok()?;
            candidates.push(StrideCandidate {
                value,
                votes,
                samples: candidate_samples,
                objects_per_slab,
            });
        }
        if let Some(matches) = summary_re.captures(line) {
            rounds = matches[1].parse().unwrap_or(0);
            samples = matches[2].parse().unwrap_or(0);
            gcd = u64::from_str_radix(&matches[3], 16).unwrap_or(0);
            decided = &matches[4] == "1";
        }
    }
    if candidates.is_empty() {
        return None;
    }
    Some(StrideProbe {
        candidates,
        rounds,
        samples,
        gcd,
        decided,
    })
}

/// The minimum number of nonzero-offset rounds required before an unconfirmed
/// stride can be recommended (mirrors the native `StrideVerifier` floor).
pub const STRIDE_MIN_SAMPLES: u32 = 3;

/// The app's `recommendStride` rules: a confirmed value wins, otherwise a
/// unanimous top candidate over >= STRIDE_MIN_SAMPLES samples is consistent;
/// ties and partial evidence are mixed; fewer samples is insufficient.
pub fn recommend_stride(probe: &StrideProbe, confirmed_value: Option<u32>) -> StrideRecommendation {
    let base = |level: StrideEvidenceLevel,
                recommended_value: Option<u32>,
                confirmed_value: Option<u32>,
                reason: StrideReason| StrideRecommendation {
        level,
        recommended_value,
        confirmed_value,
        samples: probe.samples,
        rounds: probe.rounds,
        gcd: probe.gcd,
        reason,
    };
    let confirmed = confirmed_value.filter(|value| *value > 0);
    if let Some(confirmed) = confirmed {
        let agrees = probe.samples >= STRIDE_MIN_SAMPLES
            && probe
                .candidates
                .iter()
                .any(|candidate| candidate.value == confirmed && candidate.votes == probe.samples);
        let reason = if agrees {
            StrideReason::ConfirmedAgree {
                samples: probe.samples,
            }
        } else {
            StrideReason::ConfirmedOnly {
                samples: probe.samples,
            }
        };
        return base(
            StrideEvidenceLevel::Confirmed,
            Some(confirmed),
            Some(confirmed),
            reason,
        );
    }
    let top = probe.candidates.first();
    let second = probe.candidates.get(1);
    if top.is_none() || probe.samples < STRIDE_MIN_SAMPLES {
        return base(
            StrideEvidenceLevel::Insufficient,
            None,
            None,
            StrideReason::Single {
                samples: probe.samples,
            },
        );
    }
    let top = top.expect("checked above");
    if let Some(second) = second {
        if second.votes == top.votes {
            return base(StrideEvidenceLevel::Mixed, None, None, StrideReason::Tie);
        }
    }
    if top.votes == probe.samples {
        return base(
            StrideEvidenceLevel::Consistent,
            Some(top.value),
            None,
            StrideReason::Agree {
                samples: probe.samples,
            },
        );
    }
    base(
        StrideEvidenceLevel::Mixed,
        Some(top.value),
        None,
        StrideReason::Partial {
            matches: top.votes,
            samples: probe.samples,
            runner_up: second.map(|candidate| candidate.votes).unwrap_or(0),
        },
    )
}

/// Parse `mm_struct`'s object size from `/proc/slabinfo` text. The slabinfo
/// columns are `<name> <active_objs> <num_objs> <objsize> ...`.
pub fn parse_mm_struct_stride(slabinfo: &str) -> Option<u32> {
    for line in slabinfo.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("mm_struct") {
            continue;
        }
        let _active = fields.next()?;
        let _total = fields.next()?;
        let size: u32 = fields.next()?.parse().ok()?;
        return (crate::interactive::STRIDE_MIN as u32..=crate::interactive::STRIDE_MAX as u32)
            .contains(&size)
            .then_some(size);
    }
    None
}

/// Read the root-measured `mm_struct` slab stride without assuming the app is
/// installed: `/proc/slabinfo` directly when readable, else `su -c` with a
/// short timeout (a su prompt must not hang the session).
pub fn read_root_measured_stride() -> Option<u32> {
    if let Ok(text) = std::fs::read_to_string("/proc/slabinfo") {
        if let Some(stride) = parse_mm_struct_stride(&text) {
            return Some(stride);
        }
    }
    let mut child = Command::new("su")
        .args(["-c", "cat /proc/slabinfo"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = BufReader::new(stdout).read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                let _ = child.kill();
                break;
            }
        }
    }
    let text = reader.join().unwrap_or_default();
    parse_mm_struct_stride(&text)
}

pub struct ProbeRun {
    pub exit: Option<i32>,
    pub lines: Vec<String>,
    pub timed_out: bool,
}

/// Run `libghostlock.so --run <run.json> --probe-stride` with the transport
/// document wrapped in a minimal run envelope (endgame shell: the probe
/// returns before W1 and needs no handoff targets). Output lines are streamed
/// to [log] as they arrive.
pub fn run_native_probe(
    binary: &Path,
    document: &str,
    timeout: Duration,
    log: &mut dyn FnMut(&str),
) -> Result<ProbeRun> {
    if document.len() > 1 << 20 {
        return Err(ExtractError::new(format!(
            "profile document is {} bytes; the native document limit is 1 MiB",
            document.len()
        )));
    }
    let mut value: serde_json::Value = serde_json::from_str(document).map_err(|err| {
        ExtractError::new(format!("the probe document is not JSON: {err}"))
    })?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| ExtractError::new("the probe document is not an object"))?;
    object.insert("mode".to_string(), serde_json::json!("ghostlock"));
    object.insert("backend".to_string(), serde_json::json!("libghostlock.so"));
    object.insert("endgame".to_string(), serde_json::json!("shell"));
    object.insert("status_record".to_string(), serde_json::json!(false));
    let run_path = std::env::temp_dir().join(format!(
        "ghostlock-probe-run-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let encoded = serde_json::to_vec_pretty(&value)
        .map_err(|err| ExtractError::new(format!("cannot encode the probe document: {err}")))?;
    std::fs::write(&run_path, encoded).map_err(|err| {
        ExtractError::new(format!("cannot write {}: {err}", run_path.display()))
    })?;
    let mut child = match Command::new(binary)
        .args(["--run", &run_path.to_string_lossy(), "--probe-stride"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            let _ = std::fs::remove_file(&run_path);
            return Err(ExtractError::new(format!(
                "cannot start native probe {}: {err}",
                binary.display()
            )));
        }
    };
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ExtractError::new("native probe stdout unavailable"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| ExtractError::new("native probe stderr unavailable"))?;
    let (sender, receiver) = mpsc::channel::<String>();
    let reader = |stream: Box<dyn Read + Send>, sender: mpsc::Sender<String>| {
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        })
    };
    let stdout_thread = reader(Box::new(stdout), sender.clone());
    let stderr_thread = reader(Box::new(stderr), sender.clone());
    drop(sender);
    let mut lines = Vec::new();
    let mut timed_out = false;
    let deadline = Instant::now() + timeout;
    let mut status = None;
    loop {
        while let Ok(line) = receiver.try_recv() {
            log(&line);
            lines.push(line);
        }
        match child.try_wait() {
            Ok(Some(done)) => {
                status = Some(done);
                break;
            }
            Ok(None) => {}
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ExtractError::new(format!(
                    "native probe wait failed: {err}"
                )));
            }
        }
        if Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = stdout_thread.join();
    let _ = stderr_thread.join();
    while let Ok(line) = receiver.try_recv() {
        log(&line);
        lines.push(line);
    }
    let _ = std::fs::remove_file(&run_path);
    Ok(ProbeRun {
        exit: status.and_then(|done| done.code()),
        lines,
        timed_out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(values: &[&str]) -> Vec<String> {
        values.iter().map(|line| line.to_string()).collect()
    }

    #[test]
    fn parses_the_mm_struct_stride_from_slabinfo() {
        let slabinfo = "slabinfo - version: 2.1\n# name <active_objs> <num_objs> <objsize>\nmm_struct 12 34 960 34 8 : tunables\n";
        assert_eq!(parse_mm_struct_stride(slabinfo), Some(960));
        assert_eq!(parse_mm_struct_stride("kmalloc-32 1 2 32 128 1\n"), None);
        assert_eq!(parse_mm_struct_stride("mm_struct 1 2 9 1 1\n"), None);
    }

    #[test]
    fn parses_the_native_evidence_lines() {
        let probe = parse_probe_output(&lines(&[
            "[stride] round=1 offset=0x3c0",
            "[stride] candidate value=960 votes=10/10 objects=8",
            "[stride] candidate value=1920 votes=2/10 objects=4",
            "[stride] summary rounds=10 samples=10 gcd=0x3c0 candidates=2 decided=1 attempts=12",
        ]))
        .unwrap();
        assert_eq!(probe.rounds, 10);
        assert_eq!(probe.samples, 10);
        assert_eq!(probe.gcd, 0x3c0);
        assert!(probe.decided);
        assert_eq!(probe.candidates.len(), 2);
        assert_eq!(probe.candidates[0].value, 960);
        assert_eq!(probe.candidates[0].votes, 10);
        assert_eq!(probe.candidates[0].samples, 10);
        assert_eq!(probe.candidates[0].objects_per_slab, 8);
        assert!(parse_probe_output(&lines(&["[stride] no candidate: no round produced a vote"])).is_none());
    }

    fn probe(candidates: &[(u32, u32)], samples: u32) -> StrideProbe {
        StrideProbe {
            candidates: candidates
                .iter()
                .map(|(value, votes)| StrideCandidate {
                    value: *value,
                    votes: *votes,
                    samples,
                    objects_per_slab: 8,
                })
                .collect(),
            rounds: samples,
            samples,
            gcd: 0x3c0,
            decided: candidates.len() == 1,
        }
    }

    #[test]
    fn recommendation_mirrors_the_app_rules() {
        let unanimous = recommend_stride(&probe(&[(960, 10)], 10), None);
        assert_eq!(unanimous.level, StrideEvidenceLevel::Consistent);
        assert_eq!(unanimous.recommended_value, Some(960));
        assert_eq!(unanimous.reason, StrideReason::Agree { samples: 10 });

        let partial = recommend_stride(&probe(&[(960, 6), (1920, 4)], 10), None);
        assert_eq!(partial.level, StrideEvidenceLevel::Mixed);
        assert_eq!(partial.recommended_value, Some(960));
        assert_eq!(
            partial.reason,
            StrideReason::Partial {
                matches: 6,
                samples: 10,
                runner_up: 4,
            }
        );

        let tie = recommend_stride(&probe(&[(960, 5), (1920, 5)], 10), None);
        assert_eq!(tie.level, StrideEvidenceLevel::Mixed);
        assert_eq!(tie.recommended_value, None);
        assert_eq!(tie.reason, StrideReason::Tie);

        let single = recommend_stride(&probe(&[(960, 1)], 1), None);
        assert_eq!(single.level, StrideEvidenceLevel::Insufficient);
        assert_eq!(single.recommended_value, None);
        assert_eq!(single.reason, StrideReason::Single { samples: 1 });

        let two = recommend_stride(&probe(&[(960, 2)], 2), None);
        assert_eq!(two.level, StrideEvidenceLevel::Insufficient);
        assert_eq!(two.recommended_value, None);
        assert_eq!(two.reason, StrideReason::Single { samples: 2 });

        let three = recommend_stride(&probe(&[(960, 3)], 3), None);
        assert_eq!(three.level, StrideEvidenceLevel::Consistent);
        assert_eq!(three.recommended_value, Some(960));
        assert_eq!(three.reason, StrideReason::Agree { samples: 3 });

        let confirmed = recommend_stride(&probe(&[(960, 10)], 10), Some(960));
        assert_eq!(confirmed.level, StrideEvidenceLevel::Confirmed);
        assert_eq!(confirmed.recommended_value, Some(960));
        assert_eq!(
            confirmed.reason,
            StrideReason::ConfirmedAgree { samples: 10 }
        );
        let confirmed_only = recommend_stride(&probe(&[(960, 10)], 10), Some(1024));
        assert_eq!(confirmed_only.recommended_value, Some(1024));
        assert_eq!(
            confirmed_only.reason,
            StrideReason::ConfirmedOnly { samples: 10 }
        );
        let confirmed_two = recommend_stride(&probe(&[(960, 2)], 2), Some(960));
        assert_eq!(confirmed_two.level, StrideEvidenceLevel::Confirmed);
        assert_eq!(
            confirmed_two.reason,
            StrideReason::ConfirmedOnly { samples: 2 }
        );
    }
}
