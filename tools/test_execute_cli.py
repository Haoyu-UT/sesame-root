#!/usr/bin/env python3
"""Host scripted tests for the CLI execute.sh flow.

Builds a fake unzipped-APK directory on the host and runs the real
assets/cli/execute.sh with the real extractor for --cut-run, stub backends
(libghostlock.so / libtimer.so), stub getprop/pm tools and a small
--resolve-handoff front end that exercises execute.sh's manifest build,
handoff apply and prompt pass-through. Prints PASS/FAIL per case and exits
non-zero on failure.
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REAL_EXTRACT = ROOT / "build/extract/release/ghostlock-extract"
CLI_DIR = ROOT / "app/src/main/assets/cli"
PROFILES = ROOT / "app/src/main/assets/kernel_profiles"
DITING = "5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284"
TIMER_ONLY = "5.15.194-android13-8-00038-g853eb7b6b965-ab15936612"


def host_release() -> str:
    return subprocess.check_output(["uname", "-r"], text=True).strip()


def write_exec(path: Path, text: str) -> None:
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def profile_copy(name: str, dst: Path, release: str) -> None:
    text = (PROFILES / name).read_text()
    text = text.replace(
        'release = "5.10.236-android12-9-00003-gfb24cf99ad97-ab14313284"',
        f'release = "{release}"',
    )
    text = text.replace(
        'release = "5.15.194-android13-8-00038-g853eb7b6b965-ab15936612"',
        f'release = "{release}"',
    )
    dst.write_text(text)


def setup_bundle(base: Path) -> None:
    lib = base / "lib/arm64-v8a"
    lib.mkdir(parents=True)
    shutil.copy(REAL_EXTRACT, lib / "libextract.so")
    (base / "assets/cli").mkdir(parents=True)
    shutil.copy(CLI_DIR / "execute.sh", base / "assets/cli/execute.sh")
    shutil.copy(CLI_DIR / "_common.sh", base / "assets/cli/_common.sh")
    (base / "assets/kernel_profiles").mkdir(parents=True)
    (base / "assets/modules").mkdir(parents=True)

    write_exec(
        lib / "libghostlock.so",
        """#!/bin/sh
printf 'ghostlock-argv:%s\\n' "$*" >> "$CLI_TEST_OBS"
printf 'ghostlock-run:%s\\n' "$(cat "$2")" >> "$CLI_TEST_OBS"
printf 'anchor-trusted:%s\\n' "${GHOSTLOCK_ANCHOR_TRUSTED:-0}" >> "$CLI_TEST_OBS"
echo ghostlock-stub-ran
echo 'GLKVERDICT 1 0' >&2
exit 0
""",
    )
    write_exec(
        lib / "libtimer.so",
        """#!/bin/sh
echo $$ > "$CLI_TEST_OBS.timerpid"
printf 'timer-run:%s\\n' "$(cat "$2")" >> "$CLI_TEST_OBS"
echo 'GLKVERDICT 1 0' >&2
sleep 20
""",
    )

    # Stub --resolve-handoff; --cut-run delegates to the real extractor.
    wrapper = lib / "libextract.so"
    extractor = base / "real-extract"
    shutil.move(str(wrapper), str(extractor))
    write_exec(
        wrapper,
        f"""#!/usr/bin/env python3
import json, os, subprocess, sys
from pathlib import Path
real = {str(extractor)!r}
args = sys.argv[1:]
if not args or args[0] != "--resolve-handoff":
    os.execv(real, [real] + args)
manifest_path = Path(args[1])
manifest = json.loads(manifest_path.read_text())
Path(os.environ["CLI_TEST_OBS"] + ".manifest").write_text(json.dumps(manifest))
def opt(name):
    i = args.index(name)
    return args[i + 1]
apply_run = Path(opt("--apply-run"))
stage_dir = Path(opt("--stage-dir"))
out = Path(opt("--out"))
packages = [p["name"] for p in manifest.get("packages", [])]
mode = os.environ.get("CLI_TEST_HANDOFF", "one")
feasible = []
if mode != "none":
    if len(packages) > 1:
        sys.stderr.write("Select handoff target:\\n  1) " + packages[0] + "\\n  2) " + packages[1] + "\\nChoice [1]: ")
        sys.stderr.flush()
        answer = sys.stdin.readline().strip() or "1"
        try:
            pick = int(answer) - 1
        except ValueError:
            pick = 0
        if 0 <= pick < len(packages):
            packages.insert(0, packages.pop(pick))
    stage_dir.mkdir(parents=True, exist_ok=True)
    targets_file = stage_dir / "targets.txt"
    lines = []
    take = 2 if mode == "two" else 1
    for i, pkg in enumerate(packages[:take]):
        src = stage_dir / f"handoff-{{i}}-ksud"
        src.write_bytes(b"#!/bin/sh\\n")
        src.chmod(0o755)
        feasible.append({{"kind": "ksu", "package": pkg, "label": pkg, "source": str(src), "kmi": "android12-5.10", "reason": "test"}})
        lines.append(f"ksu|{{pkg}}|{{src}}|android12-5.10")
    targets_file.write_text("\\n".join(lines) + "\\n")
    subprocess.run([real, "--stamp-run", str(apply_run), "--handoff-targets-file", str(targets_file), "--out", str(apply_run)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
report = {{
    "release": manifest["release"],
    "current_kmi": {{"value": "android12-5.10", "source": "test", "failure": None}},
    "verdicts": [],
    "feasible": feasible,
}}
out.write_text(json.dumps(report, indent=2) + "\\n")
if mode == "none":
    sys.stderr.write("error: no feasible root manager: test refused\\n")
    sys.exit(1)
""",
    )

    bin_dir = base / "bin"
    bin_dir.mkdir()
    write_exec(
        bin_dir / "getprop",
        """#!/bin/sh
case "$1" in
  ro.product.device|ro.product.vendor.device|ro.product.bootimage.device) echo diting ;;
  ro.soc.manufacturer) echo Qualcomm ;;
  ro.soc.model) echo SM8475 ;;
  ro.board.platform) echo kalama ;;
esac
""",
    )
    write_exec(
        bin_dir / "pm",
        """#!/bin/sh
if [ "$1" = "path" ]; then
    for entry in ${CLI_TEST_PM:-}; do
        case "$entry" in
            "$2"=*) printf 'package:%s\\n' "${entry#*=}" ;;
        esac
    done
fi
""",
    )
    (base / "profiles").mkdir()


def run_case(base: Path, name: str, args: list, answers: str = "", env: dict = None):
    obs = base / f"{name}.obs"
    obs.write_text("")
    run_env = {
        "PATH": f"{base / 'bin'}:{os.environ['PATH']}",
        "CLI_TEST_OBS": str(obs),
    }
    run_env.update(env or {})
    started = time.time()
    proc = subprocess.run(
        ["sh", str(base / "assets/cli/execute.sh")] + args,
        input=answers,
        text=True,
        capture_output=True,
        env=run_env,
        cwd=base,
        timeout=60,
    )
    elapsed = time.time() - started
    timer_pid = Path(str(obs) + ".timerpid")
    if timer_pid.exists():
        try:
            os.kill(int(timer_pid.read_text().strip()), 9)
        except Exception:
            pass
    return proc, obs.read_text(), elapsed


def main() -> int:
    if not REAL_EXTRACT.exists():
        print(f"missing {REAL_EXTRACT}; build the extractor first", file=sys.stderr)
        return 2
    release = host_release()
    failures = []
    with tempfile.TemporaryDirectory(prefix="glk-cli-test-") as tmp:
        base = Path(tmp) / "sesame"
        setup_bundle(base)
        diting_profile = base / "profiles/diting.conf"
        timer_profile = base / "profiles/timer.conf"
        profile_copy(f"{DITING}.conf", diting_profile, release)
        profile_copy(f"{TIMER_ONLY}.conf", timer_profile, release)

        # 1. Timer-only golden, shell endgame: single viable pipeline, no prompt;
        #    the parked timer must not make execute.sh wait for its exit.
        proc, obs, elapsed = run_case(base, "timer-shell", ["--shell", str(timer_profile)])
        run = json.loads((base / "work/run.json").read_text())
        ok = (
            proc.returncode == 0
            and elapsed < 10
            and run["mode"] == "timer"
            and run["backend"] == "libtimer.so"
            and run["endgame"] == "shell"
            and "handoff" not in run
            and "timer-run:" in obs
        )
        print(("PASS" if ok else "FAIL"), "timer shell endgame parks without blocking")
        if not ok:
            print(proc.stdout + proc.stderr)
            failures.append("timer-shell")

        # 2. GhostLock shell endgame with explicit cut answers and the anchor
        #    trust question answered.
        for f in (base / "work/.ghostlock_anchor",):
            if f.exists():
                f.unlink()
        proc, obs, _ = run_case(
            base,
            "ghostlock-shell",
            [
                "--shell",
                "--mode", "ghostlock",
                "--route", "select_stack",
                "--carrier", "native",
                "--lock-source", "page_free",
                str(diting_profile),
            ],
            answers="yes\n",
        )
        run = json.loads((base / "work/run.json").read_text())
        ok = (
            proc.returncode == 0
            and run["mode"] == "ghostlock"
            and run["backend"] == "libghostlock.so"
            and run["endgame"] == "shell"
            and "handoff" not in run
            and run["work"]["dir"] == str(base / "work")
            and "anchor-trusted:1" in obs
        )
        print(("PASS" if ok else "FAIL"), "ghostlock shell endgame with explicit answers")
        if not ok:
            print(proc.stdout + proc.stderr)
            failures.append("ghostlock-shell")

        # 3. Handoff with no manager installed: refuse with a reason and never
        #    start the backend.
        (base / "work/.ghostlock_anchor").write_text("")
        proc, obs, _ = run_case(
            base, "handoff-none", [str(timer_profile)], env={"CLI_TEST_HANDOFF": "none"}
        )
        manifest = json.loads(Path(str(base / "handoff-none.obs") + ".manifest").read_text())
        ok = (
            proc.returncode != 0
            and "no feasible root manager" in proc.stderr
            and "timer-run:" not in obs
            and manifest["packages"] == []
        )
        print(("PASS" if ok else "FAIL"), "handoff with no feasible manager refuses")
        if not ok:
            print(proc.stdout + proc.stderr)
            failures.append("handoff-none")

        # 4. One installed manager: execute.sh builds the manifest from pm path,
        #    resolves, applies handoff.targets and runs the backend.
        apk = base / "fake-base.apk"
        apk.write_bytes(b"")
        proc, obs, elapsed = run_case(
            base,
            "handoff-one",
            [str(timer_profile)],
            env={
                "CLI_TEST_HANDOFF": "one",
                "CLI_TEST_PM": f"me.weishu.kernelsu={apk}",
            },
        )
        run = json.loads((base / "work/run.json").read_text())
        manifest = json.loads(Path(str(base / "handoff-one.obs") + ".manifest").read_text())
        targets = run.get("handoff", {}).get("targets", [])
        ok = (
            proc.returncode == 0
            and elapsed < 10
            and any(p["name"] == "me.weishu.kernelsu" and p["apk_path"] == str(apk) for p in manifest["packages"])
            and len(targets) >= 1
            and targets[0]["kind"] == "ksu"
            and "timer-run:" in obs
        )
        print(("PASS" if ok else "FAIL"), "one manager: manifest, handoff apply and timer run")
        if not ok:
            print(proc.stdout + proc.stderr)
            failures.append("handoff-one")

        # 5. Two installed managers: the resolver prompt reads execute.sh's
        #    stdin and the chosen target leads the applied order.
        apk2 = base / "fake-two.apk"
        apk2.write_bytes(b"")
        proc, obs, elapsed = run_case(
            base,
            "handoff-two",
            [str(timer_profile)],
            answers="2\n",
            env={
                "CLI_TEST_HANDOFF": "two",
                "CLI_TEST_PM": (
                    f"me.weishu.kernelsu={apk} "
                    f"com.rifsxd.ksunext={apk2}"
                ),
            },
        )
        run = json.loads((base / "work/run.json").read_text())
        targets = run.get("handoff", {}).get("targets", [])
        ok = (
            proc.returncode == 0
            and elapsed < 10
            and "Select handoff target:" in proc.stderr
            and len(targets) == 2
            and targets[0]["package"] == "com.rifsxd.ksunext"
        )
        print(("PASS" if ok else "FAIL"), "handoff prompt pass-through")
        if not ok:
            print(proc.stdout + proc.stderr)
            failures.append("handoff-two")

        # 6. P3 --clean-late-load reaches handoff.options and survives stamp-run.
        proc, obs, _ = run_case(
            base,
            "handoff-clean-late-load",
            ["--clean-late-load", str(timer_profile)],
            env={
                "CLI_TEST_HANDOFF": "one",
                "CLI_TEST_PM": f"me.weishu.kernelsu={apk}",
            },
        )
        run = json.loads((base / "work/run.json").read_text())
        ok = (
            proc.returncode == 0
            and run.get("handoff", {}).get("options", {}).get("clean_late_load") is True
            and len(run.get("handoff", {}).get("targets", [])) >= 1
        )
        print(("PASS" if ok else "FAIL"), "--clean-late-load writes handoff.options.clean_late_load=true preserving targets")
        if not ok:
            print(proc.stdout + proc.stderr)
            failures.append("handoff-clean-late-load")

        # 7. --clean-late-load under --shell is ignored with a printed message.
        proc, obs, _ = run_case(
            base,
            "shell-clean-late-load",
            [
                "--shell", "--clean-late-load",
                "--mode", "ghostlock", "--route", "select_stack",
                "--carrier", "native", "--lock-source", "page_free",
                str(diting_profile),
            ],
            answers="yes\n",
        )
        run = json.loads((base / "work/run.json").read_text())
        ok = (
            proc.returncode == 0
            and "clean-late-load: ignored with --shell" in (proc.stdout + proc.stderr)
            and "options" not in run.get("handoff", {})
            and "clean_late_load" not in run
        )
        print(("PASS" if ok else "FAIL"), "--clean-late-load ignored under --shell with message")
        if not ok:
            print(proc.stdout + proc.stderr)
            failures.append("shell-clean-late-load")

    if failures:
        print("FAILED:", ", ".join(failures))
        return 1
    print("ALL PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
