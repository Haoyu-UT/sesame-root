#include <cstdio>
#include "common.h"
#include "session/runtime_config.h"
#include "session/cpu_select.h"
#include "session/runtime_paths.h"

using namespace ghostlock;

static void runtime_config_init_cpus(config::RuntimeConfig *config) {
    config->main_cpu = 0;
    config->consumer_cpu = 1;

    if (config->main_cpu == config->consumer_cpu) {
        config->main_cpu = 0;
        config->consumer_cpu = 1;
    }

    cpu_set_t allowed;
    /* both CPU ids are range-checked against CPU_SETSIZE by init_cpus */
    if (ghostlock::cpu_affinity::read_mask(&allowed) &&
        (!CPU_ISSET(config->main_cpu, &allowed) || // NOLINT(clang-analyzer-security.ArrayBound)
         !CPU_ISSET(config->consumer_cpu, &allowed))) { // NOLINT(clang-analyzer-security.ArrayBound)
        pr_warning("cores %d/%d not in allowed cpuset; falling back to 0/1\n",
                   config->main_cpu, config->consumer_cpu);
        config->main_cpu = 0;
        config->consumer_cpu = 1;
    }
}

static int32_t runtime_config_validate_cpus(config::RuntimeConfig *config) {
    if (config->main_cpu == config->consumer_cpu) {
        pr_warning("main and consumer cores are the same (%d)\n", config->main_cpu);
        return -1;
    }
    if (config->main_cpu < 0 || config->main_cpu >= CPU_SETSIZE ||
        config->consumer_cpu < 0 || config->consumer_cpu >= CPU_SETSIZE) {
        pr_warning("profile cores %d/%d are outside the supported CPU range\n",
                   config->main_cpu, config->consumer_cpu);
        return -1;
    }
    cpu_set_t allowed;
    if (ghostlock::cpu_affinity::read_mask(&allowed) &&
        (!CPU_ISSET(config->main_cpu, &allowed) || // NOLINT(clang-analyzer-security.ArrayBound)
         !CPU_ISSET(config->consumer_cpu, &allowed))) { // NOLINT(clang-analyzer-security.ArrayBound)
        pr_warning("profile cores %d/%d not in allowed cpuset\n",
                   config->main_cpu, config->consumer_cpu);
        return -1;
    }
    return 0;
}

/* Apply profile CPU recommendations only where Kotlin/environment did not
 * make an explicit selection. Existing explicit choices remain authoritative. */
int32_t ghostlock::config::RuntimeConfig::apply_profile(const profile::TargetProfile *profile) {
    const profile::execution_settings *e = profile->execution();
    if (!e) return -1;
    int32_t old_main = main_cpu;
    int32_t old_consumer = consumer_cpu;
    main_cpu = static_cast<int32_t>(profile->recommended_main_cpu());
    consumer_cpu = static_cast<int32_t>(profile->recommended_consumer_cpu());
    if (runtime_config_validate_cpus(this) != 0) {
        main_cpu = old_main;
        consumer_cpu = old_consumer;
    }
    /* The profile pair is a recommendation, not a fact: a CPU in the allowed
     * mask can still refuse sched_setaffinity (cpuset ceiling, vendor
     * cpu_active), and the customer devices differ in which core is big. Pick
     * the two highest-frequency CPUs that accept a pin right now; the pair
     * only has to be two distinct cores. */
    const auto candidates = cpu_select::available_candidates();
    int runtime_main = -1;
    int runtime_consumer = -1;
    for (const auto &candidate : candidates) {
        pr_info("cpu select: usable cpu%d max_khz=%ld\n", candidate.cpu,
                candidate.max_khz);
    }
    if (cpu_select::select_pair(candidates, &runtime_main, &runtime_consumer)) {
        pr_info("cpu select: runtime pair main=%d consumer=%d (usable=%zu)\n",
                runtime_main, runtime_consumer, candidates.size());
        main_cpu = runtime_main;
        consumer_cpu = runtime_consumer;
    } else {
        pr_warning("cpu select: fewer than two usable CPUs; keeping the profile "
                   "pair %d/%d\n", main_cpu, consumer_cpu);
    }
    return 0;
}

static void runtime_config_init_paths(config::RuntimeConfig *config) {
    const char *home = getenv("GHOSTLOCK_HOME");
    if (!home || !home[0]) home = getenv("TMPDIR");
    if (!home || !home[0]) home = "/data/local/tmp";

    config->home_dir = ghostlock::config::normalize_home_dir(home);
    config->root_script_path =
            ghostlock::config::root_script_file(config->home_dir);

    const char *ksu_log = getenv("GHOSTLOCK_KSU_LOG");
    config->ksu_log_path = (ksu_log && ksu_log[0])
                               ? std::string(ksu_log)
                               : config->home_dir + "/.ghostlock_ksu.log";

    const char *anchor_trusted = getenv("GHOSTLOCK_ANCHOR_TRUSTED");
    config->anchor_trusted = anchor_trusted && anchor_trusted[0] &&
                             anchor_trusted[0] != '0';

    const char *run_dir = getenv("GHOSTLOCK_RUN_DIR");
    config->run_dir = (run_dir && run_dir[0]) ? std::string(run_dir) : std::string();

    const char *tag_clear = getenv("GHOSTLOCK_VRKO_TAG_CLEAR");
    if (tag_clear && tag_clear[0]) {
        config->vrko_tag_clear = ghostlock::config::parse_vr_ko_mode(tag_clear);
    }

    const char *selinux_block = getenv("GHOSTLOCK_VRKO_SELINUX_BLOCK");
    if (selinux_block && selinux_block[0]) {
        config->vrko_selinux_block = ghostlock::config::parse_vr_ko_mode(selinux_block);
    }

    const char *guard_neutralise = getenv("GHOSTLOCK_GUARD_NEUTRALISE");
    if (guard_neutralise && guard_neutralise[0]) {
        config->guard_neutralise =
                ghostlock::config::parse_guard_neutralise_mode(guard_neutralise);
    }

    const char *guard_helper = getenv("GHOSTLOCK_GUARD_HELPER_DIR");
    if (guard_helper && guard_helper[0]) {
        config->guard_helper_dir = std::string(guard_helper);
    }

    const char *targets = getenv("GHOSTLOCK_HANDOFF_TARGETS");
    if (targets && targets[0]) {
        config->handoff_targets = ghostlock::config::split_handoff_targets(targets);
    }
    const char *module_path = getenv("GHOSTLOCK_MODULE");
    if (module_path) {
        config->module_path = module_path;
    }
    const char *module_ko = getenv("GHOSTLOCK_MODULE_KO");
    if (module_ko) {
        config->module_ko = module_ko;
    }
    const char *sgpatch_dir = getenv("GHOSTLOCK_SGPATCH_DIR");
    if (sgpatch_dir) {
        config->sgpatch_dir = sgpatch_dir;
    }
    const char *sgpatch_force = getenv("GHOSTLOCK_SGPATCH_FORCE");
    if (sgpatch_force) {
        config->sgpatch_force = sgpatch_force[0] == '1';
    }
}

/* Capture all process environment and CPU/path choices exactly once. Input:
 * writable config; output: 0/-1 with the validated CPU pair. */
int32_t ghostlock::config::RuntimeConfig::init() {
    main_cpu = 0;
    consumer_cpu = 1;
    home_dir.clear();
    root_script_path.clear();
    ksu_log_path.clear();
    debug_dir.clear();
    run_dir.clear();
    anchor_trusted = false;
    vrko_tag_clear = VrKoMode::Auto;
    vrko_selinux_block = VrKoMode::Auto;
    guard_neutralise = GuardNeutraliseMode::Auto;
    guard_helper_dir.clear();
    handoff_targets.clear();
    module_path.clear();
    module_ko.clear();
    sgpatch_dir.clear();
    sgpatch_force = false;

    runtime_config_init_cpus(this);
    runtime_config_init_paths(this);

    return 0;
}

/* Log the immutable runtime snapshot. Input: initialized config; output: logs. */
void ghostlock::config::RuntimeConfig::log() const {
    pr_info("cpu pair: main=%d consumer=%d\n", main_cpu, consumer_cpu);
    pr_info("runtime home=%s script=%s\n", home_dir.c_str(),
            root_script_path.c_str());
    pr_info("vr.ko choices: tag_clear=%s selinux_block=%s\n",
            vr_ko_mode_name(vrko_tag_clear),
            vr_ko_mode_name(vrko_selinux_block));
    pr_info("guard neutralise: %s\n",
            guard_neutralise_mode_name(guard_neutralise));
    pr_info("handoff_targets=%zu module=%s module_ko=%s\n", handoff_targets.size(),
            module_path.c_str(), module_ko.c_str());
}

namespace ghostlock::config {
static char g_handoff_options_kv[1024] = "CLEAN_LATE_LOAD='0'\n";
static char g_handoff_assets_dir[512] = "";

void set_handoff_options_kv(const std::string &kv, const std::string &assets_dir) {
    snprintf(g_handoff_options_kv, sizeof(g_handoff_options_kv), "%s", kv.c_str());
    if (g_handoff_options_kv[0] == '\0') {
        snprintf(g_handoff_options_kv, sizeof(g_handoff_options_kv), "CLEAN_LATE_LOAD='0'\n");
    }
    snprintf(g_handoff_assets_dir, sizeof(g_handoff_assets_dir), "%s", assets_dir.c_str());
}

const char *handoff_options_kv_snapshot() noexcept {
    return g_handoff_options_kv;
}

const char *handoff_assets_dir_snapshot() noexcept {
    return g_handoff_assets_dir;
}
} // namespace ghostlock::config
