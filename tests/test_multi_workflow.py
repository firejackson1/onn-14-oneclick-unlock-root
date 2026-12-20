"""Offline unit tests for multi-device profile matching, binary hashes, and guards."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

APP_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(APP_ROOT))

from onn_core.config import (  # noqa: E402
    diagnose_mismatch,
    load_registry,
    match_external_model,
    match_supported_profile,
    match_temp_root_profile,
)
from onn_core.ghostlock_engine import (  # noqa: E402
    build_ghostlock_args,
    generate_coffey_report,
    parse_ghostlock_output,
    resolve_ghostlock_binary,
)
from onn_core.root_engine import validate_android_boot_layout  # noqa: E402
from onn_core.transport import StopError, parse_getprop, redact_serial  # noqa: E402
from onn_core.unlock_engine import parse_lock_state, verify_packaged_files  # noqa: E402


def _yoc_props(**overrides: str) -> dict[str, str]:
    base = {
        "ro.product.device": "YOC",
        "ro.serialno": "GUSA1234567890",
        "ro.build.fingerprint": "onn/onn_4k_gtv/YOC:14/URO4.260304.011.B1/15051976:user/release-keys",
        "ro.bootloader": "01.01.260306.163417",
        "ro.boot.slot_suffix": "_a",
        "ro.product.cpu.abilist": "armeabi-v7a,armeabi",
        "ro.boot.flash.locked": "1",
        "ro.boot.vbmeta.device_state": "locked",
        "ro.boot.verifiedbootstate": "green",
        "sys.boot_completed": "1",
    }
    base.update(overrides)
    return base


def _jarvis2_us_props(**overrides: str) -> dict[str, str]:
    base = {
        "ro.product.device": "jarvis2",
        "ro.serialno": "JUSA9876543210",
        "ro.build.fingerprint": "onn/jarvis2/jarvis2:14/URO3.260203.035.A1/15640252:user/release-keys",
        "ro.bootloader": "01.01.260525.135322",
        "ro.boot.slot_suffix": "_b",
        "ro.product.cpu.abilist": "armeabi-v7a,armeabi",
    }
    base.update(overrides)
    return base


def _jarvis2_row_props(**overrides: str) -> dict[str, str]:
    base = {
        "ro.product.device": "jarvis2",
        "ro.serialno": "JCA1122334455",
        "ro.build.fingerprint": "onn/jarvis2_row/jarvis2:14/URO3.260203.009.A2/15016191:user/release-keys",
        "ro.bootloader": "01.01.260304.134947",
        "ro.boot.slot_suffix": "_a",
        "ro.product.cpu.abilist": "armeabi-v7a,armeabi",
    }
    base.update(overrides)
    return base


def _sna_props(**overrides: str) -> dict[str, str]:
    base = {
        "ro.product.device": "SNA",
        "ro.serialno": "SUSA1234567890",
        "ro.build.fingerprint": "onn/jarvis/SNA:14/URO4.260304.011.B1/15051976:user/release-keys",
        "ro.bootloader": "01.01.260304.175641",
        "ro.boot.slot_suffix": "_b",
        "ro.product.cpu.abilist": "armeabi-v7a,armeabi",
    }
    base.update(overrides)
    return base


class TestMultiDeviceOneClick(unittest.TestCase):
    def test_all_packaged_files_match_sha256_manifest(self) -> None:
        verified = verify_packaged_files()
        self.assertEqual(len(verified), 13)
        self.assertIn("bin/arm64-v8a/ghostlock", verified)
        self.assertIn("external/Magisk-v31.1.apk", verified)
        self.assertIn("external/new-boot-31.1.img", verified)
        self.assertIn("external/ssmpoc-tee-sdk34.apk", verified)
        self.assertIn("external/ssmpoc-teewrite-sdk34.apk", verified)
        self.assertIn("bin/armeabi-v7a/read_state", verified)
        self.assertIn("bin/armeabi-v7a/unlock_once_yoc", verified)
        self.assertIn("bin/armeabi-v7a/unlock_once_jarvis2", verified)

    def test_matches_yoc_profile(self) -> None:
        reg = load_registry()
        prof = match_supported_profile(_yoc_props(), reg)
        self.assertIsNotNone(prof)
        self.assertEqual(prof["id"], "yoc-15051976")
        self.assertEqual(prof["root_partition_base"], "boot")
        self.assertIsNone(match_supported_profile(_yoc_props(**{"ro.boot.slot_suffix": "_b"}), reg))

    def test_matches_yoc_16202347_profile(self) -> None:
        reg = load_registry()
        fp_16202347 = "onn/onn_4k_gtv/YOC:14/URO4.260304.092/16202347:user/release-keys"
        for slot in ("_a", "_b"):
            prof = match_supported_profile(
                _yoc_props(**{"ro.build.fingerprint": fp_16202347, "ro.boot.slot_suffix": slot}),
                reg,
            )
            self.assertIsNotNone(prof)
            self.assertEqual(prof["id"], "yoc-16202347")
            self.assertEqual(prof["root_partition_base"], "boot")
            self.assertEqual(prof["stock_partition_size"], 67108864)
            self.assertEqual(
                prof["stock_partition_sha256"],
                "edffdfed7a6c5dc66f472f09a83c6a2e4125d68e24644efdd336c0f23f994c00",
            )
            self.assertEqual(prof["unlock_binary"], "bin/armeabi-v7a/unlock_once_yoc")
            self.assertFalse(prof["foreign_patch_source"])
            self.assertIn(slot, prof["unverified_slots"])
        self.assertIsNone(
            match_supported_profile(
                _yoc_props(**{"ro.build.fingerprint": fp_16202347, "ro.serialno": "JUSA1234567890"}),
                reg,
            )
        )

    def test_matches_jarvis2_us_both_slots(self) -> None:
        reg = load_registry()
        for slot in ("_a", "_b"):
            prof = match_supported_profile(_jarvis2_us_props(**{"ro.boot.slot_suffix": slot}), reg)
            self.assertIsNotNone(prof)
            self.assertEqual(prof["id"], "jarvis2-15640252")
            self.assertEqual(prof["root_partition_base"], "init_boot")

    def test_matches_jarvis2_row_and_flags_slot_b_unverified(self) -> None:
        reg = load_registry()
        prof = match_supported_profile(_jarvis2_row_props(), reg)
        self.assertIsNotNone(prof)
        self.assertEqual(prof["id"], "jarvis2-row-15016191")
        self.assertTrue(prof["foreign_patch_source"])
        self.assertIn("_b", prof["unverified_slots"])

    def test_matches_sna_experimental_profiles(self) -> None:
        reg = load_registry()
        prof = match_supported_profile(_sna_props(), reg)
        self.assertIsNotNone(prof)
        self.assertEqual(prof["id"], "sna-15051976")
        self.assertEqual(prof["stock_partition_size"], 100663296)

        prof_162 = match_supported_profile(
            _sna_props(**{"ro.build.fingerprint": "onn/jarvis/SNA:14/URO4.260304.092/16202347:user/release-keys"}),
            reg,
        )
        self.assertIsNotNone(prof_162)
        self.assertEqual(prof_162["id"], "sna-16202347")
        self.assertEqual(prof_162["stock_partition_size"], 100663296)
        self.assertEqual(prof_162["unverified_slots"], [])

    def test_recognizes_coffey_xna_wayne_dopinder(self) -> None:
        reg = load_registry()
        for dev in ("coffey", "XNA", "wayne", "dopinder", "stephen"):
            ext = match_external_model({"ro.product.device": dev}, reg)
            self.assertIsNotNone(ext, f"Expected {dev} in known_external_models")
            self.assertIn(dev.lower(), diagnose_mismatch({"ro.product.device": dev}, reg).lower())

    def test_validate_init_boot_v4_header(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "init_boot.img"
            buf = bytearray(8388608)
            buf[:8] = b"ANDROID!"
            struct.pack_into("<II", buf, 8, 0, 102400)
            struct.pack_into("<I", buf, 40, 4)
            p.write_bytes(buf)
            info = validate_android_boot_layout(p, "init_boot", 8388608)
            self.assertEqual(info["header_version"], 4)
            self.assertEqual(info["kernel_size"], 0)

            struct.pack_into("<II", buf, 8, 4096, 102400)
            p.write_bytes(buf)
            with self.assertRaises(StopError):
                validate_android_boot_layout(p, "init_boot", 8388608)

    def test_serial_redaction_and_getprop(self) -> None:
        self.assertEqual(redact_serial("GUSA1234567890"), "GUSA<REDACTED:14chars>")
        self.assertEqual(redact_serial("JCA998877"), "JCA<REDACTED:9chars>")
        self.assertEqual(parse_getprop("[ro.product.device]: [jarvis2]\n")["ro.product.device"], "jarvis2")

    def test_parse_lock_state(self) -> None:
        raw = '{"stage":"lock_state","rc":0,"errno":0,"ret":"0x00000000","origin":4,"a":0,"b":0,"c":0}\n'
        self.assertEqual(parse_lock_state(raw), 0)

    def test_lf_line_endings(self) -> None:
        for rel in ("run.sh", "install-linux.sh", "Onn-OneClick.desktop", "onn_oneclick.py"):
            self.assertNotIn(b"\r\n", (APP_ROOT / rel).read_bytes(), f"{rel} has CRLF!")

    def test_ghostlock_coffey_profile_and_helpers(self) -> None:
        reg = load_registry()
        coffey_props = {
            "ro.product.device": "coffey",
            "ro.product.cpu.abilist": "armeabi-v7a,armeabi",
            "ro.build.id": "URO4.260304.011.B1",
        }
        prof = match_temp_root_profile(coffey_props, reg)
        self.assertIsNotNone(prof)
        self.assertEqual(prof["id"], "coffey-uro4-14")
        self.assertFalse(prof["unlocks_bootloader"])
        self.assertIsNone(
            match_temp_root_profile({"ro.product.device": "YOC", "ro.product.cpu.abilist": "armeabi-v7a"}, reg)
        )

        self.assertEqual(build_ghostlock_args("cred", 6), ["--cred", "--attempts", "6"])
        with self.assertRaises(StopError):
            build_ghostlock_args("invalid", 6)
        with self.assertRaises(StopError):
            build_ghostlock_args("cred", 9)

        parsed = parse_ghostlock_output("hits=3/3\nenforce=0\ninit check: attr/current=u:r:shell:s0\n", 99)
        self.assertTrue(parsed["succeeded"])
        self.assertTrue(parsed["selinux_permissive"])

        if (APP_ROOT / "assets" / prof["binary"]).is_file():
            self.assertTrue(resolve_ghostlock_binary(prof).is_file())
        else:
            with self.assertRaises(StopError):
                resolve_ghostlock_binary(prof)

    def test_generate_coffey_report_writes_redacted_file(self) -> None:
        from unittest.mock import MagicMock, patch

        with tempfile.TemporaryDirectory() as td:
            sess = MagicMock()
            sess.path = Path(td)
            dev = MagicMock()
            dev.s = sess
            dev.getprops.return_value = {
                "ro.product.device": "coffey",
                "ro.serialno": "CUSA1234567890",
                "ro.build.id": "URO4.260304.011.B1",
                "ro.product.cpu.abilist": "armeabi-v7a,armeabi",
            }
            dev.shell_raw.side_effect = [
                {"returncode": 0, "stdout": "5.15.196-android14-11-g3d26c188ef7e-ab14657224\n"},
                {"returncode": 0, "stdout": "aarch64\n"},
                {"returncode": 0, "stdout": "Enforcing\n"},
                {"returncode": 0, "stdout": "-1\n"},
                {"returncode": 0, "stdout": "5.15.196-android14-11-g3d26c188ef7e-ab14657224\n"},
            ]
            with patch(
                "onn_core.ghostlock_engine.scan_any_device_compatibility",
                return_value={"read_only_scan": True, "optee_avb_probe": {"avb_ta_reachable_from_shell": False}},
            ):
                rep = generate_coffey_report(dev, run_selftest=False)

            self.assertTrue(rep["exact_build_match"])
            self.assertTrue(rep["exact_kernel_match"])
            self.assertEqual(rep["kernel_arch"], "aarch64")
            self.assertTrue(Path(rep["report_file"]).is_file())


if __name__ == "__main__":
    unittest.main()
