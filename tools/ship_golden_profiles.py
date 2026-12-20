#!/usr/bin/env python3
"""Ship every golden profile from the test-kernels store into the app bundle.

Rule (CLAUDE.md): every store entry that has an option superset and at least
one feasible route is shipped as a bundled profile. Entries with
``corpus = btf-only | codegen | excluded``, entries with ``profile_provenance =
image-only | qemu-facts`` (corpus candidates whose native document is not a
shippable golden),
entries without a superset, entries without a feasible route, and a
hand-finished asset whose store entry cannot produce a complete document are
exempt.

The bundle asset is the store entry's cleaned ``document`` — the v4 profile
tree the extractor rendered, with every device pair already in
``document.devices`` — with the store-only composition applied: the measured
``kernel.heap.stride`` and the timer facts the store sweep already merged.
Nothing is converted and the extractor is not re-run: the store is the single
golden.

The document itself selects its syscall (the extractor's pick) and states the
fixed ladder through ``kernel.dirtyfrag`` / ``kernel.kdp`` / ``ghostlock.module``
/ ``timer``; there is no pipeline line and no route fallback. New assets carry
a SHIPPED GOLDEN header; ``--refresh-all`` rewrites every store-derived asset,
and a hand-finished asset (no store entry) is never touched.

Usage:
    tools/ship_golden_profiles.py --check        # report unbundled goldens, exit 1
    tools/ship_golden_profiles.py --apply        # render + index the missing ones
    tools/ship_golden_profiles.py --refresh-all  # rewrite every store-derived asset
    tools/ship_golden_profiles.py --refresh --force  # drop asset-only facts explicitly

Paths default to this checkout; override with --store/--assets.
"""
import argparse
import copy
import glob
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import migrate_profile_shape

APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(APP))  # <repo>/external/ghostlock-app -> <repo>
DEFAULT_STORE = os.path.join(ROOT, "external", "test-kernels")
DEFAULT_ASSETS = os.path.join(APP, "app", "src", "main", "assets", "kernel_profiles")
# A module profile whose `module_layout` differs from its asset's build-time
# value overrides the loader's only layout proof; the gate that proved the pair
# is recorded here (one file per release), and the check below requires it.
MODULE_GATES = os.path.join(APP, "tools", "module-layout-gates")

SKIP_CORPUS = {"btf-only", "codegen", "excluded"}
# The AArch32 compat select carrier's route block and geometry are the
# extractor's own now (analysis::apply_compat_select + report::
# conf_compat_route_geometry): a 5.10 pre-136 image whose 64-bit select is
# infeasible reports select_stack feasible with the measured family geometry,
# and the tool just renders the chosen route.


class NotShippable(Exception):
    pass


# Mechanical meta keys the tool interprets may carry a trailing `# comment`
# (`corpus = excluded  # ...`). Prose keys keep `#` inside their sentences
# (`GitHub issue #50`), so only these keys are stripped.
_COMMENTED_META_KEYS = {
    "release", "corpus", "profile_provenance", "phys", "phys_offset", "soc",
    "soc_family", "device", "devices", "stride", "pipeline", "accept",
}


def parse_meta(directory):
    fields = {}
    for line in open(os.path.join(directory, "meta.txt"), encoding="utf-8", errors="replace"):
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if key in _COMMENTED_META_KEYS:
            value = value.split("#", 1)[0].strip()
        fields.setdefault(key, value)
    return fields


def split_devices(value):
    return [part.strip().strip('"') for part in value.split(",") if part.strip()]


def entry_devices(meta, directory):
    devices = split_devices(meta.get("devices", ""))
    if not devices:
        primary = meta.get("device", "").strip().strip('"')
        if primary:
            devices = [primary]
    if not devices:
        devices = sorted(
            os.path.basename(path)
            for path in glob.glob(os.path.join(directory, "devices", "*"))
            if os.path.isdir(path)
        )
    return devices


def entry_acceptance(directory, devices):
    """The operator acceptance of a conditioned page-free pair, if recorded:
    `devices/<first>/plan.txt`, then the entry root, then `meta.txt`.

    The record names the pair (`accept = <anchor> + <scratch>`); the addresses
    are never recorded, the extractor re-derives them from the Image.
    """
    paths = []
    if devices:
        paths.append(os.path.join(directory, "devices", devices[0], "plan.txt"))
    paths.append(os.path.join(directory, "plan.txt"))
    paths.append(os.path.join(directory, "meta.txt"))
    for path in paths:
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                if key.strip() != "accept":
                    continue
                anchor, separator, scratch = value.partition("+")
                anchor, scratch = anchor.strip(), scratch.strip()
                if not separator or not anchor or not scratch:
                    continue
                return {
                    "anchor": anchor,
                    "scratch": scratch,
                    "device": devices[0] if devices else "",
                }
    return None


def read_options(directory):
    superset = None
    for path in sorted(glob.glob(os.path.join(directory, "options-*.json"))):
        superset = path
    if superset is None:
        raise NotShippable("no option superset")
    with open(superset, encoding="utf-8") as handle:
        return json.load(handle)


def require_feasible_route(options):
    """A store entry must have at least one feasible route; the document
    already states which one the run uses.

    A kernel whose GhostLock routes are all patched may still be exploitable
    by the timer engine (CVE-2026-98260), which has no native route at all:
    such an entry carries no feasible `routes` but one feasible `timer`
    pipeline, and its bundled asset is a timer-only document."""
    if any(
        route.get("verdict") == "feasible" for route in options.get("routes", [])
    ):
        return
    if any(
        entry.get("pipeline") == "timer" and entry.get("verdict") == "feasible"
        for entry in options.get("pipelines", [])
    ):
        return
    raise NotShippable("no feasible route")


PIPELINES = ["ghostlock", "dirtyfrag", "timer"]


class PipelineChoiceRequired(Exception):
    """Both pipelines are feasible and the entry records no choice."""


def feasible_pipelines(options):
    return [
        entry.get("pipeline")
        for entry in options.get("pipelines", [])
        if entry.get("verdict") == "feasible"
        and entry.get("pipeline") in PIPELINES
    ]


def pipeline_reason(options, name):
    for entry in options.get("pipelines", []):
        if entry.get("pipeline") == name:
            return entry.get("reason", "")
    return ""


def choose_pipeline_order(options, meta):
    """The entry's curation override, or the superset's derived order.

    The superset carries the extractor's `pipeline_order` (highest precedence
    first, only statically feasible entries). `meta.txt` may override it with
    one name or a comma-separated order; every entry of the result must be
    feasible on this kernel.
    """
    feasible = feasible_pipelines(options)
    if not feasible:
        reasons = "; ".join(
            f"{entry.get('pipeline')}: {entry.get('reason', '')}"
            for entry in options.get("pipelines", [])
        )
        raise NotShippable(f"no feasible pipeline ({reasons})")
    raw = (meta.get("pipeline") or "").strip().strip('"').lower()
    order = [name.strip() for name in raw.split(",") if name.strip()]
    if not order:
        order = [
            str(name).strip().lower()
            for name in options.get("pipeline_order", [])
            if str(name).strip()
        ]
    if not order:
        # A superset written before the ordered list carried only verdicts;
        # use the extractor's default ranking.
        order = (
            ["dirtyfrag", "ghostlock"]
            if "dirtyfrag" in feasible and "ghostlock" in feasible
            else feasible[:1]
        )
    seen = set()
    for name in order:
        if name not in PIPELINES:
            raise PipelineChoiceRequired(f"unknown pipeline {name}")
        if name not in feasible:
            raise PipelineChoiceRequired(
                f"pipeline {name} is not feasible: {pipeline_reason(options, name)}"
            )
        if name in seen:
            raise PipelineChoiceRequired(f"duplicate pipeline {name}")
        seen.add(name)
    return order


def _asset_document(path):
    """The asset parsed as a value tree (None when unreadable)."""
    try:
        text = open(path, encoding="utf-8").read()
    except OSError:
        return None
    try:
        return migrate_profile_shape.Parser(text, path).document()
    except migrate_profile_shape.ParseError:
        return None


def _cleaned_asset(path):
    """The asset as the cleaned document (None when it is not one)."""
    document = _asset_document(path)
    if document is None or not isinstance(document.get("release"), str):
        return None
    if not isinstance(document.get("kernel"), dict):
        return None
    return document


UMH_CARRIER_KEYS = (
    "misc_list", "uinput_misc", "simple_attr_write", "simple_attr_read",
    "debugfs_u64_set", "debugfs_u64_get", "default_llseek",
    "miscdevice_minor", "miscdevice_fops", "miscdevice_list",
    "simple_attr_set", "simple_attr_data", "simple_attr_fmt",
    "simple_attr_mutex", "fops_owner", "fops_llseek", "fops_read",
    "fops_write",
)


def umh_stage_complete(document):
    """Mirror ProfileResolver.umhStageComplete: the KDP-safe stage is armed
    only when its core facts, carrier and delivery probe are all present."""
    ghostlock = document.get("ghostlock")
    if not isinstance(ghostlock, dict):
        return False
    umh = ghostlock.get("umh")
    if not isinstance(umh, dict):
        return False
    sub = umh.get("subprocess_info")
    comp = umh.get("completion")
    carrier = umh.get("carrier")
    delivery = umh.get("delivery")
    if not all(isinstance(x, dict) for x in (sub, comp, carrier, delivery)):
        return False
    if not all(umh.get(k) is not None for k in ("text_base_delta", "exec_work", "work_func")):
        return False
    if not all(sub.get(k) is not None
               for k in ("complete", "path", "argv", "envp", "wait", "init", "cleanup")):
        return False
    if not all(comp.get(k) is not None for k in ("done", "wait", "task_list")):
        return False
    if not all(carrier.get(k) is not None for k in UMH_CARRIER_KEYS):
        return False
    return all(delivery.get(k) is not None for k in ("entry_data", "value"))


def asset_pipeline_order(path):
    """The fixed ladder the cleaned asset's verdict derives, or None."""
    document = _cleaned_asset(path)
    if document is None:
        return None
    ghostlock = document.get("ghostlock")
    timer = document.get("timer")
    kernel = document.get("kernel") or {}
    if ghostlock is None:
        return ["timer"] if timer is not None else None
    if isinstance(ghostlock, dict) and ghostlock.get("module") is not None:
        return ["module"]
    if kernel.get("kdp") is True:
        # Mirrors ProfileResolver.pipelineOrder: on KDP the timer is null,
        # DirtyFrag is feasible when the kernel says so, and GhostLock is the
        # complete KDP-safe UMH stage.
        order = []
        if kernel.get("dirtyfrag") == "feasible":
            order.append("dirtyfrag")
        if umh_stage_complete(document):
            order.append("ghostlock")
        return order
    if kernel.get("dirtyfrag") == "feasible":
        return ["dirtyfrag", "ghostlock"]
    return ["ghostlock"]

def asset_has_stride(path):
    """Whether the cleaned asset states `kernel.heap.stride`."""
    document = _cleaned_asset(path)
    if document is None:
        return False
    heap = (document.get("kernel") or {}).get("heap")
    return isinstance(heap, dict) and heap.get("stride") is not None


def requires_w1(document):
    """Mirror validate::requires_w1: the chain needs the W1 stage (and so the
    measured mm_struct slab stride) unless it is module-only, or KDP with
    neither DirtyFrag nor a complete UMH stage."""
    if not isinstance(document, dict):
        return False
    ghostlock = document.get("ghostlock")
    if not isinstance(ghostlock, dict):
        return False
    if isinstance(ghostlock.get("module"), dict):
        return False
    kernel = document.get("kernel")
    if isinstance(kernel, dict) and kernel.get("kdp") is True:
        return kernel.get("dirtyfrag") == "feasible" or umh_stage_complete(document)
    return True


STRIDE_MISSING = (
    "W1 chain needs a measured mm_struct stride, but the entry records none "
    "(meta.txt `stride` or a runtime-*.txt SLAB mm_struct line)"
)


def profile_conf_stride_problems(store):
    """Every handed-out store `profile.conf` whose W1 document has no
    `kernel.heap.stride`. The ship loop skips exempt candidate entries, so
    this catches an incomplete rendered cut on any entry."""
    problems = []
    for path in sorted(glob.glob(os.path.join(store, "*", "profile.conf"))):
        document = _cleaned_asset(path)
        if document is None or not requires_w1(document):
            continue
        heap = (document.get("kernel") or {}).get("heap")
        if not isinstance(heap, dict) or heap.get("stride") is None:
            problems.append(
                f"{os.path.relpath(path, store)}: W1 profile has no kernel.heap.stride"
            )
    return problems


# Hand-finished bundled assets: shipped in index.conf with no shippable store
# entry to derive them from. Every index.conf asset that is neither a shippable
# golden, a template, nor listed here fails --check. `soc_family` is the
# platform the physical-pair rule is decided on ("unverified" records an
# upstream device-less profile whose platform cannot be checked and whose pair
# rule is therefore not applied; the app itself still fails closed on a
# non-Qualcomm device).
HAND_FINISHED_ASSETS = {
    "5.4.233-qgki-gbb70cde46897": {
        "soc_family": "qcom",
        "note": "hand-finished DirtyFrag module chain (Mi 11 Pro, SM8350)",
    },
    "5.4.274-qgki-g76ac0b265f44": {
        "soc_family": "qcom",
        "note": "hand-finished DirtyFrag module chain (Mi 11, SM8350)",
    },
    "6.1.145-android14-11-geaa643a2c0ee-ab14763719": {
        "soc_family": "unverified",
        "note": "upstream 6.1 tcp_zerocopy profile, device-less; unverified",
    },
    "6.1.138-android14-11-g2ecae636cf9b-ab14676408": {
        "soc_family": "unverified",
        "note": "upstream 6.1 tcp_zerocopy profile, device-less; unverified",
    },
    "6.1.138-android14-11-g151cf2b6bfbe-ab13719792": {
        "soc_family": "unverified",
        "note": "upstream 6.1 tcp_zerocopy profile, device-less; unverified",
    },
    "6.1.145-android14-11-g74d1702dab4d-ab14669069": {
        "soc_family": "unverified",
        "note": "upstream 6.1 tcp_zerocopy profile, device-less; unverified",
    },
    "6.1.145-android14-11-g09f1c0074ad7-ab14226177": {
        "soc_family": "unverified",
        "note": "upstream 6.1 tcp_zerocopy profile, device-less; unverified",
    },
    "6.1.157-android14-11-ga8b0b542991e-ab15601211": {
        "soc_family": "unverified",
        "note": "upstream 6.1 tcp_zerocopy profile, device-less; unverified",
    },
    "6.1.145-android14-11-g9b69cc399ae1-ab14819715": {
        "soc_family": "unverified",
        "note": "upstream 6.1 tcp_zerocopy profile, device-less; unverified",
    },
}


def soc_family_of(meta, directory):
    """The platform family for the physical-pair rule.

    Mirrors the app's `physRule` + the store harness's meta derivation: the
    `soc` line names the vendor; when it is absent a Qualcomm sidecar
    (`xbl_config.*` / `uefi*`) identifies qcom, else the family is unknown
    (which needs both physical halves like every non-Qualcomm platform)."""
    text = (meta.get("soc") or "").strip().lower()
    if any(token in text for token in ("unisoc", "sprd", "spreadtrum")):
        return "unknown"
    if any(token in text for token in ("mediatek", "mtk", "dimensity", "helio")):
        return "mtk"
    if any(token in text for token in ("google", "tensor")):
        return "google"
    if "xring" in text:
        return "xring"
    if any(token in text for token in ("qualcomm", "qcom", "snapdragon")) or text.startswith("qc"):
        return "qcom"
    for pattern in ("xbl_config.*", "uefi*"):
        if (glob.glob(os.path.join(directory, pattern))
                or glob.glob(os.path.join(directory, "devices", "*", pattern))):
            return "qcom"
    if glob.glob(os.path.join(directory, "devices", "*", "vendor_boot.*")):
        return "mtk"
    return "unknown"


_W1_REQUIRED_SYMBOLS = ("init_task", "init_cred", "root_task_group", "selinux_state")
_W1_REQUIRED_TASK_FIELDS = (
    "prio", "normal_prio", "sched_task_group", "pi_lock", "pi_waiters",
    "pi_top_task", "pi_blocked_on", "pid", "tgid", "atomic_flags",
    "real_cred", "cred", "comm", "tasks", "seccomp",
)


def validate_bundled_asset(release, document, soc_family):
    """The run-time rules the ship gate enforces on a bundled profile.

    Mirrors the app's W1 contract (ProfileResolver.validateW1Facts and
    physPairErrors) and the stride rule: a W1 chain needs the measured
    kernel.heap.stride, the required credential/task facts, and both physical
    halves unless the platform is Qualcomm (the only family with compiled
    physical defaults). `soc_family == "unverified"` is a recorded hand-finished
    upstream profile whose platform is unknown; it is checked for the stride
    and the W1 facts only.
    """
    if not isinstance(document, dict):
        return [f"{release}: profile is not an object"]
    if not requires_w1(document):
        return []
    errors = []
    kernel = document.get("kernel")
    if not isinstance(kernel, dict):
        return [f"{release}: kernel block missing on a W1 profile"]
    heap = kernel.get("heap")
    stride = heap.get("stride") if isinstance(heap, dict) else None
    if stride is None:
        errors.append(f"{release}: kernel.heap.stride: missing on a W1 profile")
    elif not isinstance(stride, (int, float)) or not 64 <= int(stride) <= 8192:
        errors.append(f"{release}: kernel.heap.stride: {stride!r} outside 64..8192")
    symbols = kernel.get("symbols")
    for name in _W1_REQUIRED_SYMBOLS:
        if not isinstance(symbols, dict) or symbols.get(name) is None:
            errors.append(f"{release}: kernel.symbols.{name}: missing (required for W1)")
    structure = kernel.get("struct")
    task = structure.get("task") if isinstance(structure, dict) else None
    if not isinstance(task, dict):
        errors.append(f"{release}: kernel.struct.task: missing (required for W1)")
    else:
        for field in _W1_REQUIRED_TASK_FIELDS:
            if task.get(field) is None:
                errors.append(f"{release}: kernel.struct.task.{field}: missing (required for W1)")
    cred = structure.get("cred") if isinstance(structure, dict) else None
    if not isinstance(cred, dict):
        errors.append(f"{release}: kernel.struct.cred: missing (required for W1)")
    else:
        copy_size = cred.get("copy_size")
        if copy_size is None or copy_size == 0:
            errors.append(f"{release}: kernel.struct.cred.copy_size: missing (required for W1)")
        caps = cred.get("caps")
        if (not isinstance(caps, dict) or caps.get("offset") is None
                or (caps.get("count") or 0) == 0):
            errors.append(f"{release}: kernel.struct.cred.caps: incomplete (required for W1)")
    if soc_family != "qcom" and soc_family != "unverified":
        devices = document.get("devices")
        phys = None
        if isinstance(devices, dict) and devices:
            first = next(iter(devices.values()))
            if isinstance(first, dict):
                phys = first.get("phys")
        load = phys.get("load") if isinstance(phys, dict) else None
        offset = phys.get("offset") if isinstance(phys, dict) else None
        if load is None or offset is None:
            errors.append(
                f"{release}: devices.<id>.phys: incomplete (load={load!r}, offset={offset!r}) "
                f"on a non-Qualcomm platform ({soc_family}); both halves are required"
            )
    return errors


MISSING = object()

# `schema_version` and the addresses' key order are structural, so neither is
# compared as a fact.
FACT_SKIP = {
    "schema_version",
    # The engine selection is the app's default (the alphabetically first
    # viable syscall), not a store fact.
    "ghostlock.syscall", "ghostlock.carrier",
}


def flatten_facts(value, prefix=""):
    flat = {}
    for key, item in value.items():
        name = f"{prefix}.{key}" if prefix else key
        if isinstance(item, dict):
            flat.update(flatten_facts(item, name))
        else:
            flat[name] = item
    return flat


def compose_document(entry):
    """The store's cleaned document with the store-only composition: the
    measured mm struct stride. Every device pair is already in the document
    (`devices.<codename>.phys`); the timer facts are already merged by the
    store sweep. Nothing is converted here."""
    document = entry["options"].get("document")
    if not isinstance(document, dict):
        return None
    document = copy.deepcopy(document)
    kernel = document.get("kernel")
    if isinstance(kernel, dict) and entry.get("stride"):
        kernel.setdefault("heap", {})["stride"] = int(entry["stride"])
    return document


def fact_mismatches(entry, asset_path):
    """The facts where the asset and the store's document disagree.

    Symmetric on purpose: an asset-only key is a mismatch too (the store
    would otherwise silently lose it on the next refresh), and a non-null
    asset value over a store null is reported because the store cannot
    assert it. Structural keys (FACT_SKIP) are ignored in both directions.
    """
    expected = compose_document(entry)
    actual = _cleaned_asset(asset_path)
    if expected is None or actual is None:
        return []
    expected = flatten_facts(expected)
    actual = flatten_facts(actual)
    mismatched = []
    for key in sorted(set(expected) | set(actual)):
        if key in FACT_SKIP:
            continue
        if key not in expected:
            mismatched.append((key, "<absent in store>", actual[key]))
            continue
        wanted = expected[key]
        got = actual.get(key, MISSING)
        # A null in the store is not an opinion; a non-null asset value is
        # still reported because a refresh from the store would erase it.
        if wanted is None:
            if got is not MISSING and got is not None:
                mismatched.append((key, None, got))
            continue
        if got is MISSING:
            mismatched.append((key, wanted, "<absent>"))
        elif got != wanted:
            mismatched.append((key, wanted, got))
    return mismatched


def asset_only_facts(entry, asset_path):
    """Asset facts a store refresh cannot assert: keys absent from the store
    document, or non-null asset values where the store states null.

    Refreshing an asset with such facts would erase them from the bundle; the
    refresh paths refuse unless the operator passes --force.
    """
    expected = compose_document(entry)
    actual = _cleaned_asset(asset_path)
    if expected is None or actual is None:
        return []
    expected = flatten_facts(expected)
    actual = flatten_facts(actual)
    keys = []
    for key in sorted(actual):
        if key in FACT_SKIP:
            continue
        if key not in expected or (expected[key] is None and actual[key] is not None):
            keys.append(key)
    return keys


def _refuse_drop_reason(keys):
    shown = ", ".join(keys[:6])
    if len(keys) > 6:
        shown += f" (+{len(keys) - 6} more)"
    return (
        f"refusing to overwrite: asset has facts the store cannot assert ({shown}); "
        "update the store or pass --force"
    )


def mm_struct_stride(directory, meta=None):
    """The measured /proc/slabinfo mm_struct objsize, or None.

    The extractor deliberately emits no stride (a generated profile should
    measure it, not seed it); the store's QEMU runtime dump is the usual
    measurement, and a device-only entry records it in meta.txt (`stride`).
    """
    for path in sorted(glob.glob(os.path.join(directory, "runtime-*.txt"))):
        for line in open(path, encoding="utf-8", errors="replace"):
            parts = line.split()
            if len(parts) >= 5 and parts[0] == "SLAB" and parts[1] == "mm_struct":
                try:
                    return int(parts[4])
                except ValueError:
                    return None
    if meta:
        value = (meta.get("stride") or "").strip()
        if value.isdigit():
            return int(value)
    return None


def candidates(store):
    """Entries that are not excluded by corpus; no IO on the Image or superset yet."""
    found, exempt = [], []
    for meta_path in sorted(glob.glob(os.path.join(store, "*", "meta.txt"))):
        directory = os.path.dirname(meta_path)
        meta = parse_meta(directory)
        release = meta.get("release", "").strip().strip('"')
        if not release:
            continue
        corpus = meta.get("corpus", "")
        if corpus in SKIP_CORPUS:
            exempt.append((release, f"corpus = {corpus}"))
            continue
        # Provenance candidate: image-derived entry with no device/QEMU
        provenance = meta.get("profile_provenance", "").strip().strip('"')
        if provenance in ("image-only", "qemu-facts"):
            exempt.append((release, f"candidate: profile_provenance = {provenance}"))
            continue
        found.append({"release": release, "directory": directory, "meta": meta})
    return found, exempt


def feasible_route_names(options):
    return sorted(
        route.get("route")
        for route in options.get("routes", [])
        if route.get("verdict") == "feasible"
    )


def asset_route_names(path):
    """The syscall branches the cleaned asset declares (non-null blocks)."""
    document = _cleaned_asset(path)
    if document is None:
        return []
    ghostlock = document.get("ghostlock")
    if not isinstance(ghostlock, dict):
        return []
    syscalls = ghostlock.get("syscalls")
    if not isinstance(syscalls, dict):
        return []
    return [name for name, branch in syscalls.items() if branch is not None]

def validate(entry):
    options = read_options(entry["directory"])
    devices = entry_devices(entry["meta"], entry["directory"])
    if not devices:
        raise NotShippable("no device sidecar set")
    require_feasible_route(options)
    entry.update(
        options=options,
        devices=devices,
        routes=feasible_route_names(options),
        stride=mm_struct_stride(entry["directory"], entry["meta"]),
        acceptance=entry_acceptance(entry["directory"], devices),
    )
    entry["feasible_pipelines"] = feasible_pipelines(options)
    entry["requires_w1"] = requires_w1(options.get("document"))
    entry["soc_family"] = soc_family_of(entry["meta"], entry["directory"])
    return entry


def index_releases(assets):
    text = open(os.path.join(assets, "index.conf"), encoding="utf-8").read()
    return set(re.findall(r'release\s*=\s*"([^"]+)"', text))


def index_entries(assets):
    """The `(release, file)` pairs of index.conf, in order."""
    text = open(os.path.join(assets, "index.conf"), encoding="utf-8").read()
    return re.findall(r'release\s*=\s*"([^"]+)"[^}]*file\s*=\s*"([^"]+)"', text)


def index_coverage_problems(assets_dir, index_pairs, shipped_releases, only=()):
    """Every index.conf asset must be a shippable golden validated above, a
    reference template, or an explicitly recorded HAND_FINISHED_ASSETS entry.
    Hand-finished entries are validated against the same W1/stride and
    physical-pair rules (their recorded `soc_family` decides the pair rule)."""
    problems = []
    listed = {release for release, _ in index_pairs}

    def selected(release):
        return not only or any(needle in release for needle in only)

    for release, file_name in index_pairs:
        if not selected(release):
            continue
        if release.endswith("-template"):
            continue
        if release in HAND_FINISHED_ASSETS:
            spec = HAND_FINISHED_ASSETS[release]
            document = _cleaned_asset(os.path.join(assets_dir, file_name))
            if document is None:
                problems.append(f"{release}: hand-finished asset unreadable")
                continue
            problems.extend(validate_bundled_asset(release, document, spec["soc_family"]))
            continue
        if release not in shipped_releases:
            problems.append(
                f"{release}: asset in index.conf is not a shippable store golden and "
                "not a recorded hand-finished exception"
            )
    for release in sorted(HAND_FINISHED_ASSETS):
        if selected(release) and release not in listed:
            problems.append(f"{release}: recorded hand-finished asset is not in index.conf")
    return problems


def add_index_entries(text, releases):
    if not releases:
        return text
    lines = text.splitlines(keepends=True)
    start = next(
        index for index, line in enumerate(lines) if line.strip().startswith("profiles = [")
    )
    end = next(
        index for index in range(start + 1, len(lines)) if lines[index].strip() == "]"
    )
    marker = "  # GOLDEN: every test-kernels golden is shipped (tools/ship_golden_profiles.py).\n"
    block = []
    if not any(line.strip() == marker.strip() for line in lines):
        block.append(marker)
    block += [f'  {{ release = "{release}", file = "{release}.conf" }}\n' for release in releases]
    if lines[end - 1] and not lines[end - 1].endswith("\n"):
        lines[end - 1] += "\n"
    lines[end:end] = block
    return "".join(lines)


def asset_text(entry):
    """The store document rendered as a bundled asset, with its header."""
    document = compose_document(entry)
    if document is None:
        raise NotShippable("the store entry has no cleaned document")
    body = migrate_profile_shape.render(document)
    route_label = ", ".join(entry["routes"]) or "timer"
    header = (
        "# SHIPPED GOLDEN -- test-kernels golden (QEMU tier); generated, do not edit.\n"
        f"# store: {entry['release']}; routes: {route_label}; "
        f"devices: {', '.join(entry['devices'])}\n"
    )
    acceptance = entry.get("acceptance")
    if acceptance:
        header += (
            f"# page-free: {acceptance['anchor']} + {acceptance['scratch']} "
            f"(conditioned, operator-accepted; {acceptance['device']})\n"
        )
    header += "# maintained by external/ghostlock-app/tools/ship_golden_profiles.py\n"
    return header + body


def parse_module_versions(path):
    """The module asset's `__versions` entries as {symbol: crc}.

    Mirrors ModulePatch.kt's reader: ELF64 LE, section table, 64-byte
    `struct modversion_info` entries. Raises NotShippable on anything it cannot
    read, so a malformed asset never passes silently.
    """
    import struct

    data = open(path, "rb").read()
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise NotShippable("module asset is not a 64-bit little-endian ELF")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if shentsize != 64 or shnum == 0 or shoff == 0 or shoff + shnum * shentsize > len(data):
        raise NotShippable("module asset has no usable section table")
    if shstrndx >= shnum:
        raise NotShippable("module asset has no section-name table")

    def header(index):
        off = shoff + index * shentsize
        name, = struct.unpack_from("<I", data, off)
        offset, size = struct.unpack_from("<QQ", data, off + 24)
        return name, offset, size

    _, str_off, str_size = header(shstrndx)
    if str_off + str_size > len(data):
        raise NotShippable("module section names are out of bounds")
    names = data[str_off:str_off + str_size]

    def section_name(index):
        off, = struct.unpack_from("<I", data, shoff + index * shentsize)
        end = names.find(b"\0", off)
        if end < 0:
            raise NotShippable("module section name is not NUL-terminated")
        return names[off:end].decode("latin1")

    index = next((i for i in range(shnum) if section_name(i) == "__versions"), None)
    if index is None:
        raise NotShippable("module asset has no __versions section")
    _, offset, size = header(index)
    if size == 0 or size % 64 or offset + size > len(data):
        raise NotShippable("module __versions is empty or malformed")
    entries = {}
    for p in range(offset, offset + size, 64):
        crc, = struct.unpack_from("<Q", data, p)
        name = data[p + 8:p + 64].split(b"\0")[0].decode("latin1")
        if not name or name in entries:
            raise NotShippable("module __versions has an empty or duplicate name")
        entries[name] = crc
    return entries


def read_gate_record(path):
    fields = {}
    for line in open(path, encoding="utf-8"):
        match = re.match(r'\s*(\w+)\s*=\s*"?([^"\n]*)"?', line)
        if match:
            fields[match.group(1)] = match.group(2).strip()
    return fields


def check_module_profiles(assets_dir):
    """Validate every bundled module profile against its asset (plan S4).

    Rules: the asset exists and hashes to the profile's `sha256`; the profile's
    `crcs` names equal the asset's `__versions` entries; the non-`module_layout`
    values equal the asset's (they are the line's stable exports). A differing
    `module_layout` is the per-image value and needs a gate record naming the
    same asset hash and value.
    """
    index_text = open(os.path.join(assets_dir, "index.conf"), encoding="utf-8").read()
    releases = re.findall(r'release\s*=\s*"([^"]+)"', index_text)
    files = re.findall(r'file\s*=\s*"([^"]+)"', index_text)
    modules_dir = os.path.join(os.path.dirname(assets_dir), "modules")
    problems = []
    checked = 0
    gates = 0

    for release, file_name in zip(releases, files):
        document = _asset_document(os.path.join(assets_dir, file_name))
        if document is None:
            problems.append(f"{release}: unreadable profile")
            continue
        ghostlock = document.get("ghostlock")
        module = ghostlock.get("module") if isinstance(ghostlock, dict) else None
        if not isinstance(module, dict):
            continue
        checked += 1
        asset = module.get("asset")
        sha = str(module.get("sha256") or "").lower()
        crcs = module.get("crcs")
        if not isinstance(asset, str) or not asset.startswith("modules/") or not asset.endswith(".ko"):
            problems.append(f"{release}: module.asset is not modules/<name>.ko")
            continue
        if not isinstance(crcs, dict) or not crcs:
            problems.append(f"{release}: module.crcs is missing or empty")
            continue
        asset_path = os.path.join(modules_dir, os.path.basename(asset))
        if not os.path.isfile(asset_path):
            problems.append(f"{release}: asset {asset} is missing")
            continue
        have = hashlib.sha256(open(asset_path, "rb").read()).hexdigest()
        if have != sha:
            problems.append(f"{release}: sha256 {have[:12]}… != profile {sha[:12]}…")
            continue
        try:
            entries = parse_module_versions(asset_path)
        except (NotShippable, OSError) as error:
            problems.append(f"{release}: {error}")
            continue

        values = {}
        for name, raw in crcs.items():
            try:
                value = int(str(raw), 0)
            except (TypeError, ValueError):
                problems.append(f"{release}: crcs.{name} is not a number")
                continue
            if value <= 0 or value > 0xFFFFFFFF:
                problems.append(f"{release}: crcs.{name} is not a 32-bit non-zero value")
                continue
            values[str(name)] = value
        if set(values) != set(entries):
            only_profile = sorted(set(values) - set(entries))
            only_asset = sorted(set(entries) - set(values))
            if only_profile:
                problems.append(f"{release}: crcs names not in the asset: {', '.join(only_profile)}")
            if only_asset:
                problems.append(f"{release}: asset entries missing from crcs: {', '.join(only_asset)}")
            continue
        for name in sorted(values):
            if name == "module_layout":
                continue
            if values[name] != entries[name]:
                problems.append(
                    f"{release}: crcs.{name} {values[name]:#010x} != asset {entries[name]:#010x}"
                )
        if "module_layout" not in values:
            problems.append(f"{release}: crcs.module_layout is missing")
            continue
        if values["module_layout"] != entries["module_layout"]:
            gates += 1
            record = os.path.join(MODULE_GATES, release + ".txt")
            if not os.path.isfile(record):
                problems.append(
                    f"{release}: module_layout override has no gate record "
                    f"({os.path.relpath(record, APP)})"
                )
                continue
            fields = read_gate_record(record)
            if fields.get("asset_sha256", "").lower() != sha:
                problems.append(f"{release}: gate record asset_sha256 does not match the profile")
            if fields.get("module_layout", "").lower() != f'0x{values["module_layout"]:08x}':
                problems.append(f"{release}: gate record module_layout does not match the profile")
    return checked, gates, problems


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="report only, exit 1 on a missing or mismatched golden")
    parser.add_argument("--apply", action="store_true", help="render and index the missing goldens")
    parser.add_argument("--refresh", action="store_true", help="rewrite an existing SHIPPED GOLDEN asset that --apply would otherwise refuse")
    parser.add_argument("--refresh-all", action="store_true", help="re-render every shipped golden from the store as the route superset")
    parser.add_argument("--store", default=DEFAULT_STORE)
    parser.add_argument("--assets", default=DEFAULT_ASSETS)
    parser.add_argument(
        "--only", action="append", default=[],
        help="limit to releases matching any given substring (debugging)",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="overwrite an asset even when it carries facts the store cannot assert "
             "(explicitly dropping them)",
    )
    args = parser.parse_args()
    if args.check and (args.apply or args.refresh or args.refresh_all):
        parser.error("--check is mutually exclusive with --apply/--refresh/--refresh-all")

    found, exempt = candidates(args.store)
    index = index_releases(args.assets)
    assets = {
        os.path.basename(path)[:-5]
        for path in glob.glob(os.path.join(args.assets, "*.conf"))
    }

    if args.refresh_all:
        refreshed, failed = [], []
        for entry in found:
            release = entry["release"]
            if args.only and not any(needle in release for needle in args.only):
                continue
            asset_path = os.path.join(args.assets, release + ".conf")
            if not os.path.isfile(asset_path):
                continue
            try:
                validate(entry)
                entry["choice_pipeline_order"] = choose_pipeline_order(
                    entry["options"], entry["meta"]
                )
            except NotShippable:
                continue
            except PipelineChoiceRequired as error:
                failed.append((release, str(error)))
                continue
            if entry.get("requires_w1") and not entry.get("stride"):
                failed.append((release, STRIDE_MISSING))
                continue
            errors = validate_bundled_asset(
                release, compose_document(entry) or {}, entry.get("soc_family", "unknown")
            )
            if errors:
                failed.append((release, "; ".join(errors[:3])))
                continue
            if not args.force:
                lost = asset_only_facts(entry, asset_path)
                if lost:
                    failed.append((release, _refuse_drop_reason(lost)))
                    continue
            try:
                text = asset_text(entry)
            except Exception as error:  # noqa: BLE001 - report each entry, keep going
                failed.append((release, str(error)))
                continue
            with open(asset_path, "w", encoding="utf-8") as handle:
                handle.write(text)
            refreshed.append(release)
        for release in refreshed:
            print(f"refreshed {release}")
        for release, error in failed:
            print(f"FAILED  {release}: {error}", file=sys.stderr)
        print(f"refreshed {len(refreshed)}, failed {len(failed)}")
        return 1 if failed else 0

    bundled = 0
    bundled_releases = set()
    missing = []
    mismatched_entries = []
    for entry in found:
        release = entry["release"]
        if args.only and not any(needle in release for needle in args.only):
            continue
        asset_path = os.path.join(args.assets, release + ".conf")
        has_asset = os.path.isfile(asset_path)
        try:
            validate(entry)
        except NotShippable as error:
            reason = str(error)
            # An asset backed by a store entry that cannot produce a shippable
            # profile is a failure, not a hand-finished exception: the
            # hand-finished assets are the explicit HAND_FINISHED_ASSETS table.
            if has_asset:
                entry["reasons"] = [f"asset present but entry is not shippable: {reason}"]
                mismatched_entries.append(entry)
            else:
                exempt.append((release, reason))
            continue
        feasible = entry["feasible_pipelines"]
        if has_asset:
            if entry.get("requires_w1") and not entry.get("stride"):
                entry["reasons"] = [STRIDE_MISSING]
                mismatched_entries.append(entry)
                continue
            if not feasible:
                entry["reasons"] = ["asset present but no feasible pipeline"]
                missing.append(entry)
                continue
            try:
                expected = choose_pipeline_order(entry["options"], entry["meta"])
            except PipelineChoiceRequired as error:
                entry["reasons"] = [str(error)]
                missing.append(entry)
                continue
            chosen = asset_pipeline_order(asset_path)
            if chosen is None:
                entry["reasons"] = [
                    f"asset has no pipeline line (expected {', '.join(expected)})"
                ]
                missing.append(entry)
                continue
            if chosen != expected:
                entry["reasons"] = [
                    f"asset pipeline {chosen} != derived order {expected}"
                ]
                missing.append(entry)
                continue
            asset_routes = asset_route_names(asset_path)
            # The cleaned document has no route order: compare as a set.
            if sorted(asset_routes) != sorted(entry["routes"]):
                entry["reasons"] = [
                    f"asset routes {asset_routes} != derived {entry['routes']}"
                ]
                mismatched_entries.append(entry)
                continue
            if release not in index:
                entry["reasons"] = ["asset present but not in index.conf"]
                missing.append(entry)
                continue
            if entry.get("stride") and not asset_has_stride(asset_path):
                entry["reasons"] = [
                    f"asset has no mm_struct_sz (entry stride {entry['stride']}); "
                    "use --refresh"
                ]
                missing.append(entry)
                continue
            facts = fact_mismatches(entry, asset_path)
            if facts:
                entry["reasons"] = [
                    f"{key}: expected {wanted!r}, got {got!r}"
                    for key, wanted, got in facts[:6]
                ]
                if len(facts) > 6:
                    entry["reasons"].append(f"... {len(facts) - 6} more")
                mismatched_entries.append(entry)
                continue
            errors = validate_bundled_asset(
                release, _cleaned_asset(asset_path) or {}, entry.get("soc_family", "unknown")
            )
            if errors:
                entry["reasons"] = errors[:6]
                mismatched_entries.append(entry)
                continue
            bundled += 1
            bundled_releases.add(release)
            continue
        try:
            entry["choice_pipeline_order"] = choose_pipeline_order(
                entry["options"], entry["meta"]
            )
        except PipelineChoiceRequired as error:
            entry["reasons"] = [str(error)]
            missing.append(entry)
            continue
        except NotShippable as error:
            exempt.append((release, str(error)))
            continue
        entry["reasons"] = []
        if entry.get("requires_w1") and not entry.get("stride"):
            entry["reasons"].append(STRIDE_MISSING)
        if release not in index:
            entry["reasons"].append("not in index.conf")
        entry["reasons"].append("no asset file")
        missing.append(entry)

    if args.check:
        for entry in missing:
            print(f"MISSING {entry['release']}: {', '.join(entry['reasons'])}")
        for entry in mismatched_entries:
            print(f"MISMATCH {entry['release']}: {', '.join(entry['reasons'])}")
        for name in sorted(index):
            if name not in assets:
                print(f"ORPHAN index entry {name}: no asset file")
        module_checked, module_gates, module_problems = check_module_profiles(args.assets)
        for problem in module_problems:
            print(f"MODULE {problem}")
        conf_problems = profile_conf_stride_problems(args.store)
        for problem in conf_problems:
            print(f"STRIDE {problem}")
        index_pairs = index_entries(args.assets)
        coverage_problems = index_coverage_problems(
            args.assets, index_pairs, bundled_releases, only=args.only
        )
        for problem in coverage_problems:
            print(f"COVERAGE {problem}")
        hand_finished = sum(
            1 for release, _ in index_pairs
            if release in HAND_FINISHED_ASSETS
            and (not args.only or any(needle in release for needle in args.only))
        )
        print(
            f"{bundled} bundled, {len(missing)} missing, "
            f"{len(mismatched_entries)} mismatched, {len(exempt)} exempt"
        )
        print(
            f"module profiles: {module_checked} checked, {module_gates} layout gate(s), "
            f"{len(module_problems)} problem(s)"
        )
        print(
            f"profile.conf stride audit: {len(conf_problems)} problem(s)"
        )
        print(
            f"index coverage: {hand_finished} hand-finished checked, "
            f"{len(coverage_problems)} problem(s)"
        )
        return 1 if (
            missing or mismatched_entries or module_problems or conf_problems
            or coverage_problems
        ) else 0

    if not missing:
        for entry in mismatched_entries:
            print(f"MISMATCH {entry['release']}: {', '.join(entry['reasons'])}")
        print(
            f"{bundled} bundled, 0 missing, "
            f"{len(mismatched_entries)} mismatched, {len(exempt)} exempt"
        )
        return 1 if mismatched_entries else 0
    shipped = []
    refreshed = []
    failures = []
    index_path = os.path.join(args.assets, "index.conf")
    for entry in missing:
        asset_path = os.path.join(args.assets, entry["release"] + ".conf")
        exists = os.path.isfile(asset_path)
        if exists and not args.refresh:
            failures.append((entry["release"], "asset exists; use --refresh to rewrite it"))
            continue
        if exists:
            first = open(asset_path, encoding="utf-8").readline()
            if not first.startswith("# SHIPPED GOLDEN"):
                failures.append((entry["release"], "asset is hand-finished; not overwritten"))
                continue
            if not args.force:
                lost = asset_only_facts(entry, asset_path)
                if lost:
                    failures.append((entry["release"], _refuse_drop_reason(lost)))
                    continue
        if entry.get("requires_w1") and not entry.get("stride"):
            failures.append((entry["release"], STRIDE_MISSING))
            continue
        errors = validate_bundled_asset(
            entry["release"], compose_document(entry) or {},
            entry.get("soc_family", "unknown"),
        )
        if errors:
            failures.append((entry["release"], "; ".join(errors[:3])))
            continue
        if "choice_pipeline_order" not in entry:
            try:
                entry["choice_pipeline_order"] = choose_pipeline_order(
                    entry["options"], entry["meta"]
                )
            except (PipelineChoiceRequired, NotShippable) as error:
                failures.append((entry["release"], str(error)))
                continue
        try:
            text = asset_text(entry)
        except Exception as error:  # noqa: BLE001 - report each entry, keep going
            failures.append((entry["release"], str(error)))
            continue
        with open(asset_path, "w", encoding="utf-8") as handle:
            handle.write(text)
        if exists:
            refreshed.append(entry["release"])
        else:
            shipped.append(entry["release"])

    new_index = [release for release in sorted(shipped) if release not in index]
    if new_index:
        text = open(index_path, encoding="utf-8").read()
        text = add_index_entries(text, new_index)
        with open(index_path, "w", encoding="utf-8") as handle:
            handle.write(text)

    for release in shipped:
        print(f"shipped {release}")
    for release in refreshed:
        print(f"refreshed {release}")
    for release, reason in exempt:
        print(f"exempt  {release}: {reason}")
    for release, error in failures:
        print(f"FAILED  {release}: {error}", file=sys.stderr)
    for entry in mismatched_entries:
        print(f"MISMATCH {entry['release']}: {', '.join(entry['reasons'])}")
    print(
        f"shipped {len(shipped)}, refreshed {len(refreshed)}, exempt {len(exempt)}, "
        f"failed {len(failures)}, mismatched {len(mismatched_entries)}, "
        f"already bundled {bundled}"
    )
    return 1 if failures or mismatched_entries else 0


if __name__ == "__main__":
    sys.exit(main())
