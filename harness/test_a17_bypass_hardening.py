"""Regression tests for A17 Direct Ninja Bypass hardening & pool shaping."""
from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from forge_core import cli, config, engine, graph, storage
from forge_core.store import Router


class TestA17BypassHardening(unittest.TestCase):
    def test_shape_ninja_pools_caps_depth_and_preserves_mtime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            soong = root / "out" / "soong"
            soong.mkdir(parents=True)
            nf = soong / "build.lineage_shiba.ninja"
            nf.write_text(
                "pool highmem_pool\n"
                "  depth = 8\n\n"
                "pool local_pool\n"
                "  depth = 16\n\n"
                "pool small_pool\n"
                "  depth = 1\n",
                encoding="utf-8",
            )
            orig_ns = 1_700_000_000_123_456_789
            os.utime(nf, ns=(orig_ns, orig_ns))

            changed = graph.shape_ninja_pools(root, highmem_depth=2)
            self.assertEqual(changed, 1)
            txt = nf.read_text(encoding="utf-8")
            self.assertIn("pool highmem_pool\n  depth = 2", txt)
            self.assertIn("pool local_pool\n  depth = 4", txt)
            self.assertIn("pool small_pool\n  depth = 1", txt)
            self.assertEqual(nf.stat().st_mtime_ns, orig_ns)

    def test_require_bypass_refuses_soong_ui_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "build" / "soong").mkdir(parents=True)
            (root / "build" / "soong" / "soong_ui.bash").write_text("#!/bin/bash\n", encoding="utf-8")
            (root / ".source_ready").write_text("ok", encoding="utf-8")

            rom = config.RomProfile(
                name="LineageOS",
                android_version=17,
                manifest_url="https://example.com/m",
                manifest_branch="lineage-23.2",
                lunch="lineage_shiba-trunk_staging-userdebug",
            )
            rom.compute_key()
            dev = config.DeviceProfile(name="Pixel 8", codenames=["shiba"])
            plan = config.Plan(rom=rom, device=dev, version={}, runner_image="ubuntu-24.04", apt_packages=[])

            with mock.patch.dict(os.environ, {"FORGE_REQUIRE_BYPASS": "1"}):
                with mock.patch("forge_core.engine.subprocess.Popen") as popen_mock:
                    res = engine.run_slice(plan, root, "bacon", 600, root / "build.log")
                    popen_mock.assert_not_called()

            self.assertEqual(res["classification"], "error")
            self.assertEqual(res["stop_reason"], "bypass-required")
            self.assertEqual(res["rc"], 1)

    def test_storage_reserves_raw_headroom_for_swap_and_tmp(self) -> None:
        self.assertLessEqual(storage.MAX_CAP_GB, 70.0)
        self.assertEqual(storage.compute_cap_gb(65.0), 55.0)

    def test_run_single_slice_enforces_bypass_when_graph_exists(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store_dir = root / "store"
            build_root = root / "aosp"
            (build_root / "build" / "soong").mkdir(parents=True)
            (build_root / "build" / "soong" / "soong_ui.bash").write_text("#!/bin/bash\n", encoding="utf-8")
            (build_root / ".source_ready").write_text("ok", encoding="utf-8")

            rom = config.RomProfile(
                name="LineageOS",
                android_version=17,
                manifest_url="https://example.com/m",
                manifest_branch="lineage-23.2",
                lunch="lineage_shiba-trunk_staging-userdebug",
            )
            rom.compute_key()
            dev = config.DeviceProfile(name="Pixel 8", codenames=["shiba"])
            plan = config.Plan(rom=rom, device=dev, version={}, runner_image="ubuntu-24.04", apt_packages=[])

            store = Router(backend="fs", fs_root=store_dir)
            mhash = "1e29e74671baae8b"
            store.target_update(rom.key, src_tag=f"src-{mhash}", slice=1)
            gtag = graph.graph_tag(mhash, rom.lunch)
            store.create(gtag, "graph", "test")

            args = mock.MagicMock()
            args.log = str(root / "slice.log")

            seen_env = {}

            def fake_run_slice(*_a, **_kw):
                seen_env["FORGE_REQUIRE_BYPASS"] = os.environ.get("FORGE_REQUIRE_BYPASS")
                return {"rc": 1, "elapsed_s": 0, "classification": "error",
                        "rom_zip": "", "stop_reason": "bypass-required", "disk": {}}

            with mock.patch("forge_core.cli.engine.run_slice", side_effect=fake_run_slice):
                with mock.patch("forge_core.cli.relay.bank_critical", return_value=False):
                    with mock.patch("forge_core.cli.relay.bank", return_value=True):
                        cli._run_single_slice(plan, store, build_root, 600, args, False)

            self.assertEqual(seen_env.get("FORGE_REQUIRE_BYPASS"), "1")
            self.assertNotIn("FORGE_REQUIRE_BYPASS", os.environ)

    def test_stale_graph_in_restored_state_triggers_graph_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_soong = root / "out" / "soong"
            out_soong.mkdir(parents=True)
            (root / "Android.bp").write_text("// bp\n", encoding="utf-8")
            (root / "out" / "combined-lineage_shiba.ninja").write_text("subninja\n", encoding="utf-8")
            (root / "out" / "build-lineage_shiba.ninja").write_text("rule\n", encoding="utf-8")
            (root / "out" / ".ninja_log").write_text("# ninja log v5\n", encoding="utf-8")
            (root / "out" / ".ninja_deps").write_bytes(b"")
            sn = out_soong / "build.lineage_shiba.ninja"
            sn.write_text("pool highmem_pool\n  depth = 8\n", encoding="utf-8")
            # Make soong graph older than Android.bp -> discover_graph() is True,
            # but bypass_ready() refuses on G3!
            old_ts = root.joinpath("Android.bp").stat().st_mtime - 3600
            os.utime(sn, (old_ts, old_ts))

            self.assertIsNotNone(engine.discover_graph(root))
            self.assertIsNone(engine.bypass_ready(root))

    def test_require_bypass_forbids_soong_ui_replay_on_ninja_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "build" / "soong").mkdir(parents=True)
            (root / "build" / "soong" / "soong_ui.bash").write_text("#!/bin/bash\n", encoding="utf-8")
            (root / ".source_ready").write_text("ok", encoding="utf-8")
            combined = root / "out" / "combined-lineage_shiba.ninja"
            combined.parent.mkdir(parents=True)
            combined.write_text("subninja\n", encoding="utf-8")

            rom = config.RomProfile(
                name="LineageOS",
                android_version=17,
                manifest_url="https://example.com/m",
                manifest_branch="lineage-23.2",
                lunch="lineage_shiba-trunk_staging-userdebug",
            )
            rom.compute_key()
            dev = config.DeviceProfile(name="Pixel 8", codenames=["shiba"])
            plan = config.Plan(rom=rom, device=dev, version={}, runner_image="ubuntu-24.04", apt_packages=[])

            fake_proc = mock.MagicMock()
            fake_proc.pid = 999999
            fake_proc.wait.return_value = 1

            with mock.patch.dict(os.environ, {"FORGE_REQUIRE_BYPASS": "1"}), \
                 mock.patch("forge_core.engine.bypass_ready", return_value=combined), \
                 mock.patch("forge_core.engine.subprocess.Popen", return_value=fake_proc) as popen_mock:
                res = engine.run_slice(plan, root, "bacon", 600, root / "build.log")
                all_cmds = " ".join(str(c) for c in popen_mock.call_args_list)
                self.assertIn("combined-lineage_shiba.ninja", all_cmds)
                self.assertNotIn("--make-mode", all_cmds)
                self.assertEqual(res["rc"], 1)
                self.assertEqual(res["classification"], "error")

    def test_bank_graph_includes_soong_raw_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            build_root = root / "aosp"
            soong = build_root / "out" / "soong"
            raw_file = soong / "raw-lineage_shiba" / "88" / "88ffef"
            raw_file.parent.mkdir(parents=True)
            raw_file.write_text("raw-data", encoding="utf-8")
            (soong / "build.lineage_shiba.ninja").write_text("rule\n", encoding="utf-8")
            (build_root / "out" / "combined-lineage_shiba.ninja").write_text("subninja\n", encoding="utf-8")
            (build_root / "out" / "build-lineage_shiba.ninja").write_text("rule\n", encoding="utf-8")
            (build_root / "out" / ".ninja_log").write_text("# ninja log v5\n", encoding="utf-8")
            (build_root / "out" / ".ninja_deps").write_bytes(b"")

            store = Router(backend="fs", fs_root=root / "store")
            ok = graph.bank_graph(build_root, store, "1e29e74671baae8b", "lineage_shiba-trunk_staging-userdebug")
            self.assertTrue(ok)

            # Wipe out/ and restore from banked graph -> raw-* file must return
            import shutil
            shutil.rmtree(build_root / "out")
            self.assertTrue(graph.restore_graph(build_root, store, "1e29e74671baae8b", "lineage_shiba-trunk_staging-userdebug"))
            self.assertTrue(raw_file.exists())
            self.assertEqual(raw_file.read_text(encoding="utf-8"), "raw-data")

    def test_align_banked_graph_mtimes_fixes_cold_out_skew(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            soong = root / "out" / "soong"
            soong.mkdir(parents=True)
            (root / "prebuilts" / "build-tools" / "linux-x86" / "bin").mkdir(parents=True)
            ninja_bin = root / "prebuilts" / "build-tools" / "linux-x86" / "bin" / "ninja"
            ninja_bin.write_text("#!/bin/sh\n", encoding="utf-8")
            ninja_bin.chmod(0o755)
            (root / "out" / ".ninja_log").write_text("# ninja log v5\n", encoding="utf-8")
            (root / "out" / ".ninja_deps").write_bytes(b"")
            soong_ninja = soong / "build.lineage_shiba.0.ninja"
            combined = root / "out" / "combined-lineage_shiba.ninja"
            kati_ninja = root / "out" / "build-lineage_shiba.ninja"
            soong_ninja.write_text("rule\n", encoding="utf-8")
            combined.write_text("subninja\n", encoding="utf-8")
            kati_ninja.write_text("rule\n", encoding="utf-8")
            bp = root / "Android.bp"
            bp.write_text("cc_library {}\n", encoding="utf-8")

            # Simulate cold out/ where graph was packed earlier than src-mtimes.txt
            os.utime(soong_ninja, (1791564296.0, 1791564296.0))
            os.utime(combined, (1791564296.0, 1791564296.0))
            os.utime(kati_ninja, (1791564296.0, 1791564296.0))
            os.utime(bp, (1795841129.0, 1795841129.0))

            self.assertIsNone(engine.bypass_ready(root))
            cli._align_banked_graph_mtimes(root)
            self.assertEqual(engine.bypass_ready(root), combined)


if __name__ == "__main__":
    unittest.main()
