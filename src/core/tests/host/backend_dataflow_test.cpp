/*
 * Host data-flow test: drive the real cve_2026_43499 backend and root_child
 * frontend through Pipeline::run with the attack primitives stubbed. The
 * stage sequence, retries, chain rounds and handoff all execute unchanged; the
 * script decides the verify/probe outcomes.
 */

#include "host_attack_script.hpp"

#include "route/pipeline.hpp"
#include "session/backend/cve_2026_43499_backend.hpp"
#include "session/exploit_session.hpp"
#include "session/root_child_frontend.hpp"

#include <cstdio>
#include <cstdint>
#include <algorithm>

namespace {
    using ghostlock::host::script;

    void reset_script() {
        auto &s = script();
        s = ghostlock::host::HostAttackScript{};
        s.spawn_default = {4242, 0xffff888000001000ULL};
    }

    int32_t count_calls(const char *name) {
        int32_t n = 0;
        for (const auto &call : script().calls) {
            if (call == name) ++n;
        }
        return n;
    }

    bool expect(bool condition, const char *message) {
        if (!condition) std::printf("FAIL: %s\n", message);
        return condition;
    }

    ghostlock::runtime::RunResult run_once(uint64_t sig_enforce_offset = 0) {
        ghostlock::profile::kernel_offsets decoded{};
        decoded.meta.kernel_major = 6;
        decoded.execution.w1_attempts = 3;
        decoded.execution.w1_scratch_repair_attempts = 1;
        decoded.execution.w2_attempts = 4;
        decoded.execution.w3_chain_rounds = 2;
        decoded.execution.w3_attempts = 3;
        decoded.offsets.sig_enforce = sig_enforce_offset;
        ghostlock::session::g_exploit_session.profile =
                ghostlock::profile::TargetProfile::from(&decoded);
        return ghostlock::runtime::Pipeline<
            ghostlock::session::frontend::RootChildPolicy,
            ghostlock::session::backend::Cve2026_43499Policy,
            ghostlock::route::SelectPolicy>::run(
            ghostlock::session::g_exploit_session, decoded, nullptr);
    }

    bool test_happy_path() {
        reset_script();
        const auto result = run_once();
        bool ok = true;
        ok &= expect(result.code == ghostlock::runtime::RunCode::Completed,
                     "happy: pipeline should complete");
        ok &= expect(result.stage == ghostlock::runtime::RunStage::Frontend,
                     "happy: terminal stage is the frontend");
        ok &= expect(count_calls("spawn") == 1, "happy: exactly one victim spawn");
        ok &= expect(count_calls("verify_w2") >= 1, "happy: W2 verified");
        ok &= expect(count_calls("verify_seccomp") >= 1, "happy: W3 seccomp verified");
        ok &= expect(count_calls("route") >= 1, "happy: at least one route write");
        return ok;
    }

    bool test_w2_retry_until_success() {
        reset_script();
        script().verify_w2 = {0, 0, 1};
        const auto result = run_once();
        bool ok = true;
        ok &= expect(result.code == ghostlock::runtime::RunCode::Completed,
                     "retry: pipeline completes after late W2 success");
        /* First attempt verifies once; the second attempt verifies before and
         * after the write, where the queued success lands. */
        ok &= expect(count_calls("verify_w2") == 3, "retry: verify_w2 called 3 times");
        ok &= expect(count_calls("spawn") == 1, "retry: same child retried, not respawned");
        return ok;
    }

    bool test_w2_exhausts_attempts() {
        reset_script();
        script().verify_w2_default = 0;
        const auto result = run_once();
        const uint32_t attempts =
                ghostlock::session::g_exploit_session.profile.w2_attempts();
        bool ok = true;
        ok &= expect(result.code == ghostlock::runtime::RunCode::Failed,
                     "exhaust: pipeline fails");
        ok &= expect(result.stage == ghostlock::runtime::RunStage::Backend,
                     "exhaust: failure is in the backend");
        ok &= expect(count_calls("verify_w2") >= static_cast<int32_t>(attempts),
                     "exhaust: verify_w2 ran at least w2_attempts times");
        return ok;
    }

    bool test_selinux_retry_then_w2() {
        reset_script();
        script().verify_selinux = {0, 1};
        const auto result = run_once();
        bool ok = true;
        ok &= expect(result.code == ghostlock::runtime::RunCode::Completed,
                     "selinux: pipeline completes");
        ok &= expect(count_calls("verify_selinux") == 2,
                     "selinux: verify_selinux retried twice");
        return ok;
    }
    bool test_w2_victim_gone_stops() {
        reset_script();
        /* A fatal verify (-1) is "the victim is gone": the stage must stop after
         * that attempt instead of routing more writes at a dead task. */
        script().verify_w2 = {-1};
        script().verify_w2_default = 1;
        const auto result = run_once();
        bool ok = true;
        ok &= expect(result.code == ghostlock::runtime::RunCode::Failed,
                     "gone: pipeline fails");
        ok &= expect(count_calls("verify_w2") == 1, "gone: exactly one verify");
        ok &= expect(count_calls("arm_w2_spin") == 1, "gone: one spin arm for the W2 attempt");
        return ok;
    }

    bool test_sig_enforce_skipped_without_symbol() {
        reset_script();
        script().sig_enforce_state = 1;
        const auto result = run_once(0);
        bool ok = true;
        ok &= expect(result.code == ghostlock::runtime::RunCode::Completed,
                     "sig-skip: pipeline completes");
        ok &= expect(count_calls("sig_enforce_state") == 0,
                     "sig-skip: no sysfs read without the profile symbol");
        ok &= expect(count_calls("verify_sig_enforce") == 0,
                     "sig-skip: no verify without the profile symbol");
        return ok;
    }

    bool test_sig_enforce_off_skips_write() {
        reset_script();
        script().sig_enforce_state = 0;
        const auto result = run_once(0x245dc60);
        bool ok = true;
        ok &= expect(result.code == ghostlock::runtime::RunCode::Completed,
                     "sig-off: pipeline completes");
        ok &= expect(count_calls("sig_enforce_state") == 1,
                     "sig-off: sysfs read once");
        ok &= expect(count_calls("verify_sig_enforce") == 0,
                     "sig-off: no write/verify when enforcement is off");
        return ok;
    }

    bool test_sig_enforce_write_retries_then_verifies() {
        reset_script();
        script().sig_enforce_state = 1;
        script().verify_sig_enforce = {0, 1};
        const auto result = run_once(0x245dc60);
        bool ok = true;
        ok &= expect(result.code == ghostlock::runtime::RunCode::Completed,
                     "sig-write: pipeline completes");
        ok &= expect(count_calls("verify_sig_enforce") == 2,
                     "sig-write: verify retried once then succeeded");
        const auto &calls = script().calls;
        const auto state = std::find(calls.begin(), calls.end(), "sig_enforce_state");
        const auto verify_sig = std::find(calls.begin(), calls.end(), "verify_sig_enforce");
        const auto verify_w2 = std::find(calls.begin(), calls.end(), "verify_w2");
        ok &= expect(state != calls.end() && verify_sig != calls.end() &&
                     verify_w2 != calls.end() && state < verify_sig && verify_sig < verify_w2,
                     "sig-write: W1s runs before the credential chain");
        return ok;
    }

    bool test_sig_enforce_miss_warns_and_continues() {
        reset_script();
        script().sig_enforce_state = 1;
        script().verify_sig_enforce_default = 0;
        const auto result = run_once(0x245dc60);
        bool ok = true;
        ok &= expect(result.code == ghostlock::runtime::RunCode::Completed,
                     "sig-miss: best-effort stage still hands off");
        ok &= expect(count_calls("verify_sig_enforce") >= 3,
                     "sig-miss: stage retried its write");
        return ok;
    }

    bool test_w2_arms_spin_before_the_write() {
        reset_script();
        const auto result = run_once();
        bool ok = true;
        ok &= expect(result.code == ghostlock::runtime::RunCode::Completed,
                     "arm: pipeline completes");
        ok &= expect(count_calls("arm_w2_spin") == 1, "arm: one W2 spin arm");
        /* The arm is recorded before the first W2 verify. */
        const auto &calls = script().calls;
        const auto arm = std::find(calls.begin(), calls.end(), "arm_w2_spin");
        const auto first_verify = std::find(calls.begin(), calls.end(), "verify_w2");
        ok &= expect(arm != calls.end() && first_verify != calls.end() && arm < first_verify,
                     "arm: spin armed before the first W2 verify");
        return ok;
    }
} // namespace

int main() {
    bool ok = true;
    ok &= test_happy_path();
    ok &= test_w2_retry_until_success();
    ok &= test_w2_exhausts_attempts();
    ok &= test_selinux_retry_then_w2();
    ok &= test_w2_victim_gone_stops();
    ok &= test_w2_arms_spin_before_the_write();
    ok &= test_sig_enforce_skipped_without_symbol();
    ok &= test_sig_enforce_off_skips_write();
    ok &= test_sig_enforce_write_retries_then_verifies();
    ok &= test_sig_enforce_miss_warns_and_continues();
    if (ok) {
        std::puts("backend_dataflow_test: ok");
        return 0;
    }
    return 1;
}
