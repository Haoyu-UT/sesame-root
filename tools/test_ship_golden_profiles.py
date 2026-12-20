#!/usr/bin/env python3
"""Caller tests for ship_golden_profiles.py with the unified extractor verifier.

Exercises every ship caller that verifies a profile: --check (golden asset,
hand-finished asset, index coverage, v4 profile.conf audit), --apply and
--refresh-all.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, TOOLS)
import ship_golden_profiles as ship

REPO = os.path.dirname(os.path.dirname(os.path.dirname(TOOLS)))
STORE = os.path.join(REPO, "external", "test-kernels")
ASSETS = os.path.join(TOOLS, "..", "app", "src", "main", "assets", "kernel_profiles")
ASSETS = os.path.abspath(ASSETS)
GOLDEN = "5.15.178-android13-8-00006-g0c6055fd2d8b-ab13363910"


def extractor():
    path = os.environ.get("GHOSTLOCK_EXTRACT_BIN") or os.path.join(
        TOOLS, "..", "build", "extract", "release", "ghostlock-extract"
    )
    path = os.path.abspath(path)
    if not os.path.isfile(path):
        raise unittest.SkipTest(f"extractor not built: {path}")
    return path


class ShipVerifierCallersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ship-verifier-test-")
        self.store = os.path.join(self.tmp, "store")
        self.assets = os.path.join(self.tmp, "assets")
        os.makedirs(self.store)
        os.makedirs(self.assets)
        modules = os.path.join(TOOLS, "..", "app", "src", "main", "assets", "modules")
        if os.path.isdir(modules):
            shutil.copytree(os.path.abspath(modules), os.path.join(self.tmp, "modules"))
        self.entry = os.path.join(self.store, GOLDEN)
        os.makedirs(self.entry)
        source = os.path.join(STORE, GOLDEN)
        shutil.copyfile(os.path.join(source, "meta.txt"), os.path.join(self.entry, "meta.txt"))
        shutil.copyfile(
            os.path.join(source, "options-" + GOLDEN + ".json"),
            os.path.join(self.entry, "options-" + GOLDEN + ".json"),
        )
        shutil.copyfile(os.path.join(ASSETS, GOLDEN + ".conf"),
                        os.path.join(self.assets, GOLDEN + ".conf"))
        self.index = [
            '  { release = "%s", file = "%s.conf" }' % (GOLDEN, GOLDEN),
        ]
        for release in sorted(ship.HAND_FINISHED_ASSETS):
            shutil.copyfile(os.path.join(ASSETS, release + ".conf"),
                            os.path.join(self.assets, release + ".conf"))
            self.index.append(
                '  { release = "%s", file = "%s.conf" }' % (release, release)
            )
        self.write_index()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_index(self):
        with open(os.path.join(self.assets, "index.conf"), "w", encoding="utf-8") as handle:
            handle.write("profiles = [\n" + "\n".join(self.index) + "\n]\n")

    def run_ship(self, *args):
        proc = subprocess.run(
            [
                sys.executable,
                os.path.join(TOOLS, "ship_golden_profiles.py"),
                *args,
                "--store", self.store,
                "--assets", self.assets,
                "--extractor", extractor(),
            ],
            capture_output=True,
            text=True,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def test_check_valid_store_and_hand_finished_assets(self):
        code, stdout, stderr = self.run_ship("--check")
        self.assertEqual(code, 0, f"stdout:\n{stdout}\nstderr:\n{stderr}")
        self.assertIn("1 bundled", stdout)
        self.assertIn("index coverage: 10 hand-finished checked, 0 problem(s)", stdout)

    def test_check_rejects_invalid_golden_asset(self):
        path = os.path.join(self.assets, GOLDEN + ".conf")
        text = open(path, encoding="utf-8").read()
        text = text.replace("stride = 1024", "stride = 7", 1)
        open(path, "w", encoding="utf-8").write(text)
        code, stdout, stderr = self.run_ship("--check")
        self.assertEqual(code, 1, stdout + stderr)
        self.assertIn("MISMATCH " + GOLDEN, stdout)
        self.assertIn("kernel.heap.stride", stdout)

    def test_check_rejects_unmapped_index_asset(self):
        fake = "99.9.9-fake"
        shutil.copyfile(os.path.join(self.assets, GOLDEN + ".conf"),
                        os.path.join(self.assets, fake + ".conf"))
        self.index.append('  { release = "%s", file = "%s.conf" }' % (fake, fake))
        self.write_index()
        code, stdout, stderr = self.run_ship("--check")
        self.assertEqual(code, 1, stdout + stderr)
        self.assertIn("COVERAGE " + fake, stdout)

    def test_check_rejects_invalid_hand_finished_asset(self):
        release = "6.1.157-android14-11-ga8b0b542991e-ab15601211"
        path = os.path.join(self.assets, release + ".conf")
        text = open(path, encoding="utf-8").read()
        text = text.replace("stride = 1024", "stride = null", 1)
        open(path, "w", encoding="utf-8").write(text)
        code, stdout, stderr = self.run_ship("--check")
        self.assertEqual(code, 1, stdout + stderr)
        self.assertIn("COVERAGE " + release, stdout)
        self.assertIn("kernel.heap.stride", stdout)

    def test_check_rejects_invalid_v4_profile_conf(self):
        source = os.path.join(STORE, GOLDEN, "profile.conf")
        path = os.path.join(self.entry, "profile.conf")
        shutil.copyfile(source, path)
        text = open(path, encoding="utf-8").read()
        text = text.replace("stride = 1024", "stride = null", 1)
        open(path, "w", encoding="utf-8").write(text)
        code, stdout, stderr = self.run_ship("--check")
        self.assertEqual(code, 1, stdout + stderr)
        self.assertIn("PROFILE " + GOLDEN + "/profile.conf", stdout)
        self.assertIn("kernel.heap.stride", stdout)

    def test_apply_and_refresh_all(self):
        os.remove(os.path.join(self.assets, GOLDEN + ".conf"))
        code, stdout, stderr = self.run_ship("--apply")
        self.assertEqual(code, 0, f"stdout:\n{stdout}\nstderr:\n{stderr}")
        self.assertIn("shipped " + GOLDEN, stdout)
        asset_path = os.path.join(self.assets, GOLDEN + ".conf")
        self.assertTrue(os.path.isfile(asset_path))
        self.assertTrue(open(asset_path, encoding="utf-8").readline().startswith("# SHIPPED GOLDEN"))

        code, stdout, stderr = self.run_ship("--refresh-all")
        self.assertEqual(code, 0, f"stdout:\n{stdout}\nstderr:\n{stderr}")
        self.assertIn("refreshed " + GOLDEN, stdout)

    def test_apply_refuses_invalid_store_document(self):
        options_path = os.path.join(self.entry, "options-" + GOLDEN + ".json")
        options = json.load(open(options_path, encoding="utf-8"))
        options["document"]["kernel"]["symbols"]["init_task"] = None
        with open(options_path, "w", encoding="utf-8") as handle:
            json.dump(options, handle)
        os.remove(os.path.join(self.assets, GOLDEN + ".conf"))
        code, stdout, stderr = self.run_ship("--apply")
        self.assertEqual(code, 1, f"stdout:\n{stdout}\nstderr:\n{stderr}")
        self.assertIn("FAILED  " + GOLDEN, stderr)
        self.assertIn("kernel.symbols.init_task", stderr)


if __name__ == "__main__":
    unittest.main()
