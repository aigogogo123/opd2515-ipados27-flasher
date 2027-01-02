#!/usr/bin/env python3
"""Offline unit tests for opd2515-ipados27-flasher skill scripts (mocked ADB, zero hardware touched)."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import uuid
import zipfile
import zlib
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_ROOT / "skills" / "opd2515-ipados27-flasher"
SCRIPTS_DIR = SKILL_DIR / "scripts"
TEMPLATE_TOML = SKILL_DIR / "resources" / "unixnu.toml.template"

GIB = 1024 ** 3
MIB = 1024 ** 2
SECTOR = 4096


def load_module(script_name: str):
    path = SCRIPTS_DIR / script_name
    spec = importlib.util.spec_from_file_location(script_name.replace(".py", ""), path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


preflight = load_module("preflight_check.py")
backup = load_module("backup_device.py")
setup_p17 = load_module("setup_dualboot_p17.py")
upgrade_p17 = load_module("atomic_upgrade_p17.py")
rollback = load_module("rollback_factory.py")
extract_fw = load_module("extract_vendor_fw.py")
extract_ipsw = load_module("extract_ipsw_ipados27.py")
extract_esp = load_module("extract_esp_kit.py")
grow_seed = load_module("grow_data_seed.py")
apply_b50 = load_module("apply_build50_patches.py")


def cp(stdout: str = "", stderr: str = "", rc: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["adb"], returncode=rc, stdout=stdout, stderr=stderr)


DEFAULT_512G_BYTES = 509272391680
DEFAULT_512G_LBA = DEFAULT_512G_BYTES // SECTOR  # 124,334,080
DEFAULT_256G_LBA = (int(235.9 * GIB) // SECTOR)
DEFAULT_256G_BYTES = DEFAULT_256G_LBA * SECTOR


def _build_gpt_header_sector(
    my_lba: int,
    alt_lba: int,
    first_usable: int,
    last_usable: int,
    disk_guid: bytes,
    part_entry_lba: int,
    num_entries: int = 128,
    entry_size: int = 128,
    part_array_crc: int = 0,
) -> bytes:
    sec = bytearray(SECTOR)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        sec,
        0,
        b"EFI PART",
        0x00010000,
        92,
        0,
        0,
        my_lba,
        alt_lba,
        first_usable,
        last_usable,
        disk_guid,
        part_entry_lba,
        num_entries,
        entry_size,
        part_array_crc,
    )
    crc = zlib.crc32(sec[:92]) & 0xFFFFFFFF
    struct.pack_into("<I", sec, 16, crc)
    return bytes(sec)


def make_fake_gpt_primary(total_lba: int = DEFAULT_512G_LBA, disk_guid: bytes | None = None) -> bytes:
    guid = disk_guid or bytes.fromhex("00112233445566778899aabbccddeeff")
    buf = bytearray(6 * SECTOR)
    buf[510:512] = b"\x55\xaa"
    buf[446 + 4] = 0xEE
    hdr = _build_gpt_header_sector(
        my_lba=1,
        alt_lba=total_lba - 1,
        first_usable=6,
        last_usable=total_lba - 6,
        disk_guid=guid,
        part_entry_lba=2,
    )
    buf[SECTOR:2 * SECTOR] = hdr
    return bytes(buf)


def make_fake_gpt_backup(total_lba: int = DEFAULT_512G_LBA, disk_guid: bytes | None = None) -> bytes:
    guid = disk_guid or bytes.fromhex("00112233445566778899aabbccddeeff")
    buf = bytearray(5 * SECTOR)
    hdr = _build_gpt_header_sector(
        my_lba=total_lba - 1,
        alt_lba=1,
        first_usable=6,
        last_usable=total_lba - 6,
        disk_guid=guid,
        part_entry_lba=total_lba - 5,
    )
    buf[4 * SECTOR:5 * SECTOR] = hdr
    return bytes(buf)


def sha256_b(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_verified_backup_dir(
    base: Path,
    total_lba: int = DEFAULT_512G_LBA,
    disk_guid: bytes | None = None,
) -> tuple[Path, dict[str, bytes], dict[str, str]]:
    bdir = base / "backup"
    bdir.mkdir(parents=True, exist_ok=True)
    blobs = {
        "sda-gpt-primary.bin": make_fake_gpt_primary(total_lba=total_lba, disk_guid=disk_guid),
        "sda-gpt-backup.bin": make_fake_gpt_backup(total_lba=total_lba, disk_guid=disk_guid),
        "efisp-sde88.bin": b"SDE88_FACTORY_EFISP_IMAGE" * 256,
        "BOOTENTRIES.orig": b"Normal Boot:ABL_normal.efi\n%Android Tools:tools\\ENTRIES\n",
    }
    sums: dict[str, str] = {}
    lines: list[str] = []
    for name, data in blobs.items():
        (bdir / name).write_bytes(data)
        d = sha256_b(data)
        sums[name] = d
        lines.append(f"{d}  {name}")
    (bdir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return bdir, blobs, sums


def create_payload_kit(base: Path, toml_text: str | None = None) -> tuple[Path, dict[str, str]]:
    kdir = base / "kit"
    kdir.mkdir(parents=True, exist_ok=True)
    toml_body = toml_text if toml_text is not None else TEMPLATE_TOML.read_text(encoding="utf-8")
    files = {
        "UniXNU.efi": b"MZ_UNIXNU_EFI_TEST" * 16,
        "DarwinBoot.efi": b"MZ_DARWINBOOT_EFI_TEST" * 16,
        "unixnu.toml": toml_body.encode("utf-8"),
        "scratch-data.img": b"DBRDISK1_SCRATCH_TEST" * 16,
        "kernel-stable.macho": b"FEEDFACF_KERNEL_TEST" * 32,
        "kernel-stable.macho.adt": b"ADT_TEST" * 16,
        "kernel-stable.macho.gpuaddon": b"GPUADDON_TEST" * 32,
        "kernel-stable.macho.trustcache": b"TRUSTCACHE_TEST" * 16,
    }
    sums: dict[str, str] = {}
    for name, data in files.items():
        (kdir / name).write_bytes(data)
        sums[name] = sha256_b(data)
    return kdir, sums


def create_upgrade_dir(
    base: Path,
    toml_text: str | None = None,
    include_vroot: bool = False,
) -> tuple[Path, dict[str, str]]:
    udir = base / "upgrade"
    udir.mkdir(parents=True, exist_ok=True)
    toml_body = toml_text if toml_text is not None else TEMPLATE_TOML.read_text(encoding="utf-8")
    files = {
        "kernel-stable.macho": b"NEW_KERNEL_B46" * 32,
        "kernel-stable.macho.adt": b"NEW_ADT_B46" * 16,
        "kernel-stable.macho.gpuaddon": b"NEW_GPU_B46" * 32,
        "kernel-stable.macho.trustcache": b"NEW_TC_B46" * 16,
        "unixnu.toml": toml_body.encode("utf-8"),
    }
    if include_vroot:
        files["kernel-stable.macho.vroot"] = b"NEW_VROOT_B50" * 16
    sums: dict[str, str] = {}
    lines: list[str] = []
    for name, data in files.items():
        (udir / name).write_bytes(data)
        d = sha256_b(data)
        sums[name] = d
        lines.append(f"{d}  {name}")
    (udir / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return udir, sums


def make_sgdisk_info(
    part_num: int,
    name: str,
    type_guid: str,
    first_lba: int,
    last_lba: int,
    unique_guid: str = "11111111-2222-3333-4444-555555555555",
) -> str:
    return (
        f"Partition GUID code: {type_guid} (Mock Type)\n"
        f"Partition unique GUID: {unique_guid}\n"
        f"First sector: {first_lba} (at 10.0 GiB)\n"
        f"Last sector: {last_lba} (at 200.0 GiB)\n"
        f"Partition size: {last_lba - first_lba + 1} sectors\n"
        f"Partition name: '{name}'\n"
    )


class TestPreflightCheck(unittest.TestCase):
    def _mock_adb_for_device(
        self,
        model: str = "OPD2515",
        device: str = "OP6548L1",
        locked: str = "0",
        vboot: str = "orange",
        uid_out: str = "uid=0(root) gid=0(root)",
        lun0_bytes: int = 509272391680,
        p16_gib: int = 328,
        p17_guid: str | None = None,
        has_bootentries: bool = True,
    ):
        p16_sectors = (p16_gib * GIB) // SECTOR
        p16_first = 38350592
        p16_last = p16_first + p16_sectors - 1
        p16_text = make_sgdisk_info(16, "unixnu", "0FC63DAF-8483-4772-8E79-3D69D8477DE4", p16_first, p16_last)
        if p17_guid:
            p17_text = make_sgdisk_info(17, "unixnu_esp", p17_guid, p16_last + 1, p16_last + (512 * MIB) // SECTOR)
        else:
            p17_text = "Partition #17 does not exist.\n"

        def fake_run(cmd, **kwargs):
            if "get-state" in cmd:
                return cp("device\n")
            if "getprop" in cmd:
                prop = cmd[-1]
                mapping = {
                    "ro.product.model": model,
                    "ro.product.device": device,
                    "ro.build.display.id": "OPD2515_16.0.8.310(CN01)",
                    "ro.boot.slot_suffix": "_a",
                    "ro.boot.flash.locked": locked,
                    "ro.boot.verifiedbootstate": vboot,
                }
                return cp(mapping.get(prop, "") + "\n")
            shell_str = cmd[-1]
            if "su -c id" in shell_str:
                return cp(uid_out + "\n")
            if "blockdev --getsize64 /dev/block/sda" in shell_str:
                return cp(f"{lun0_bytes}\n4096\n")
            if "BOOTENTRIES" in shell_str:
                if has_bootentries:
                    return cp("HAS_BOOTENTRIES\nHAS_ABL_NORMAL\nNormal Boot:ABL_normal.efi\n")
                return cp("")
            if "sgdisk --info=16" in shell_str:
                return cp(p16_text)
            if "sgdisk --info=17" in shell_str:
                return cp(p17_text)
            if "dd if=/dev/block/by-name/unixnu" in shell_str:
                return cp("SHNGROOT\nSHNGDATA\n")
            return cp("")

        return fake_run

    def test_detects_512gb_sku_and_passes(self):
        fake = self._mock_adb_for_device(lun0_bytes=509272391680, p16_gib=328)
        with mock.patch.object(subprocess, "run", side_effect=fake):
            code, rep = preflight.run_preflight(serial="TESTSER512")
        self.assertEqual(code, preflight.EXIT_OK)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["storage"]["sku"], "512GB")
        self.assertEqual(rep["partitions"]["headroom"]["target_data_gib"], 306)

    def test_detects_256gb_sku_and_passes(self):
        lun0_256 = int(235.9 * GIB)
        fake = self._mock_adb_for_device(lun0_bytes=lun0_256, p16_gib=150)
        with mock.patch.object(subprocess, "run", side_effect=fake):
            code, rep = preflight.run_preflight()
        self.assertEqual(code, preflight.EXIT_OK)
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["storage"]["sku"], "256GB")
        self.assertEqual(rep["partitions"]["headroom"]["target_data_gib"], 128)

    def test_detects_256gb_sku_balanced_118g_p16(self):
        lun0_256 = int(235.9 * GIB)
        fake = self._mock_adb_for_device(lun0_bytes=lun0_256, p16_gib=118)
        with mock.patch.object(subprocess, "run", side_effect=fake):
            code, rep = preflight.run_preflight()
        self.assertEqual(code, preflight.EXIT_OK)
        self.assertEqual(rep["storage"]["sku"], "256GB")
        self.assertEqual(rep["partitions"]["headroom"]["target_data_gib"], 96)

    def test_rejects_non_opd2515_device(self):
        fake = self._mock_adb_for_device(model="Pixel 9 Pro", device="caiman")
        with mock.patch.object(subprocess, "run", side_effect=fake):
            code, rep = preflight.run_preflight()
        self.assertEqual(code, preflight.EXIT_SAFETY)
        self.assertFalse(rep["ok"])

    def test_rejects_opd2516_variant(self):
        fake = self._mock_adb_for_device(model="OPD2516", device="OP6548L2")
        with mock.patch.object(subprocess, "run", side_effect=fake):
            code, rep = preflight.run_preflight()
        self.assertEqual(code, preflight.EXIT_SAFETY)
        self.assertIn("OPD2516", rep["checks"][-1]["message"])

    def test_rejects_locked_bootloader(self):
        fake = self._mock_adb_for_device(locked="1", vboot="green")
        with mock.patch.object(subprocess, "run", side_effect=fake):
            code, rep = preflight.run_preflight()
        self.assertEqual(code, preflight.EXIT_SAFETY)

    def test_rejects_existing_p17_with_ef00(self):
        fake = self._mock_adb_for_device(p17_guid=preflight.FORBIDDEN_EF00_GUID)
        with mock.patch.object(subprocess, "run", side_effect=fake):
            code, rep = preflight.run_preflight()
        self.assertEqual(code, preflight.EXIT_SAFETY)
        self.assertTrue(any("EF00" in c["message"] and not c["passed"] for c in rep["checks"]))

    def test_dry_run_json_executes_zero_adb_calls(self):
        buf = io.StringIO()
        with mock.patch.object(subprocess, "run") as m_run, redirect_stdout(buf):
            rc = preflight.main(["--dry-run", "--json", "--serial", "SER01"])
        self.assertEqual(rc, 0)
        m_run.assert_not_called()
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["dry_run"])
        self.assertEqual(payload["serial"], "SER01")


class TestBackupDevice(unittest.TestCase):
    def test_refuses_overwrite_existing_verified_backup_without_force(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td))
            with mock.patch.object(subprocess, "run") as m_run:
                code, rep = backup.run_backup(out_dir=bdir, force=False)
            self.assertEqual(code, backup.EXIT_SAFETY)
            self.assertIn("--force", rep["error"])
            m_run.assert_not_called()

    def test_successful_backup_and_cold_verify(self):
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "fresh_backup"
            blobs = {
                "sda-gpt-primary.bin": make_fake_gpt_primary(),
                "sda-gpt-backup.bin": make_fake_gpt_backup(),
                "efisp-sde88.bin": b"EFISP_DATA" * 128,
                "BOOTENTRIES.orig": b"Normal Boot:ABL_normal.efi\n",
            }
            sums = {k: sha256_b(v) for k, v in blobs.items()}
            sha_out = "\n".join(f"{sums[k]}  {k}" for k in backup.BACKUP_FILES) + "\n"

            def fake_run(cmd, **kwargs):
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    return cp(("OPD2515" if cmd[-1] == "ro.product.model" else "OP6548L1") + "\n")
                if "pull" in cmd:
                    remote = cmd[cmd.index("pull") + 1]
                    local = Path(cmd[cmd.index("pull") + 2])
                    fname = Path(remote).name
                    local.write_bytes(blobs[fname])
                    return cp("1 file pulled.\n")
                s = cmd[-1]
                if "su -c id" in s:
                    return cp("uid=0(root)\n")
                if "blockdev --getsize64" in s:
                    return cp("509272391680\n4096\n")
                if "sha256sum" in s:
                    return cp(sha_out)
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_run):
                code, rep = backup.run_backup(out_dir=out_dir, serial="ABC123")
            self.assertEqual(code, backup.EXIT_OK, rep)
            self.assertTrue(rep["ok"])
            self.assertTrue((out_dir / "SHA256SUMS.txt").is_file())
            self.assertEqual(len(rep["files"]), 4)


class TestSetupDualbootP17(unittest.TestCase):
    def test_refuses_missing_backup_before_adb(self):
        with tempfile.TemporaryDirectory() as td:
            kdir, _ = create_payload_kit(Path(td))
            missing_bk = Path(td) / "no_such_backup"
            with mock.patch.object(subprocess, "run") as m_run:
                code, rep = setup_p17.run_setup(backup_dir=missing_bk, payload_dir=kdir)
            self.assertEqual(code, setup_p17.EXIT_SAFETY)
            self.assertIn("Backup directory does not exist", rep["error"])
            m_run.assert_not_called()

    def test_refuses_corrupt_backup_sha_before_adb(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td))
            kdir, _ = create_payload_kit(Path(td))
            (bdir / "BOOTENTRIES.orig").write_bytes(b"TAMPERED\n")
            with mock.patch.object(subprocess, "run") as m_run:
                code, rep = setup_p17.run_setup(backup_dir=bdir, payload_dir=kdir)
            self.assertEqual(code, setup_p17.EXIT_SAFETY)
            self.assertIn("SHA-256 mismatch", rep["error"])
            m_run.assert_not_called()

    def test_hard_refuses_ef00_code_and_guid(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td))
            kdir, _ = create_payload_kit(Path(td))
            for bad_type in ("EF00", "ef00", "C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "8300"):
                with mock.patch.object(subprocess, "run") as m_run:
                    code, rep = setup_p17.run_setup(backup_dir=bdir, payload_dir=kdir, gpt_type=bad_type, dry_run=True)
                self.assertEqual(code, setup_p17.EXIT_SAFETY, f"Failed to reject {bad_type}")
                m_run.assert_not_called()

    def test_rejects_boot_guard_keys_in_unixnu_toml(self):
        base_toml = TEMPLATE_TOML.read_text(encoding="utf-8")
        for bad_line in (
            'fallback = "ipados-stable"',
            "max_failures = 2",
            'boot_guard_platform = "opd2515"',
        ):
            mutated = base_toml.replace('default = "ipados-stable"', f'default = "ipados-stable"\n{bad_line}')
            ok, errs = setup_p17.validate_unixnu_toml(mutated)
            self.assertFalse(ok, f"Should reject Boot Guard key: {bad_line}")
            self.assertTrue(any("Boot Guard" in e for e in errs))

    def test_rejects_fb_10bit_unless_allowed(self):
        base_toml = TEMPLATE_TOML.read_text(encoding="utf-8")
        mutated = base_toml.replace("fb-bgra=1", "fb-bgra=1 fb-10bit=1")
        ok_default, errs = setup_p17.validate_unixnu_toml(mutated, allow_10bit=False)
        self.assertFalse(ok_default)
        self.assertTrue(any("fb-10bit=1" in e for e in errs))
        ok_override, _ = setup_p17.validate_unixnu_toml(mutated, allow_10bit=True)
        self.assertTrue(ok_override)

    def test_rejects_oversized_boot_args(self):
        base_toml = TEMPLATE_TOML.read_text(encoding="utf-8")
        long_arg = "x=1 " * 260  # > 1020 bytes
        mutated = base_toml.replace("lite=1", f"lite=1 {long_arg}")
        ok, errs = setup_p17.validate_unixnu_toml(mutated)
        self.assertFalse(ok)
        self.assertTrue(any("1019" in e for e in errs))

    def test_template_toml_validates_cleanly(self):
        text = TEMPLATE_TOML.read_text(encoding="utf-8")
        ok1, errs1 = setup_p17.validate_unixnu_toml(text)
        ok2, errs2 = upgrade_p17.validate_unixnu_toml(text)
        self.assertTrue(ok1, errs1)
        self.assertTrue(ok2, errs2)
        args_lines = re.findall(r'^args\s*=\s*"([^"]+)"', text, flags=re.MULTILINE)
        self.assertEqual(len(args_lines), 2)
        for args_val in args_lines:
            self.assertEqual(len(args_val.encode("utf-8")), 816)
            self.assertLess(len(args_val.encode("utf-8")), 1020)
            self.assertIn("awdl=1", args_val.split())
            self.assertIn("fb-bgra=1", args_val.split())
            self.assertIn("tu-cb=0", args_val.split())
            self.assertIn("dpu-vrr=1", args_val.split())
            self.assertNotIn("fb-10bit=1", args_val.split())
            for promoted in (
                "offline-mobile-graphics-load=1",
                "offline-mobile-graphics-client=1",
                "owner-staged-apps=1",
                "owner-dataprotect=1",
            ):
                self.assertNotIn(promoted, args_val.split())

    def test_drid_v2_format_crc_and_uniqueness_across_calls(self):
        rec1 = setup_p17.generate_unique_drid_v2()
        rec2 = setup_p17.generate_unique_drid_v2()
        self.assertEqual(len(rec1), 64)
        self.assertEqual(len(rec2), 64)
        self.assertNotEqual(rec1, rec2, "Two generated DRID v2 records must be unique")

        m1 = setup_p17.validate_drid_v2(rec1)
        m2 = setup_p17.validate_drid_v2(rec2)
        self.assertNotEqual(m1["ecid"], m2["ecid"])
        self.assertNotEqual(m1["mac"], m2["mac"])
        self.assertNotEqual(m1["serial"], m2["serial"])
        self.assertNotEqual(m1["mlb"], m2["mlb"])

        # Exact byte-level checks matching DarwinIdentity.h
        self.assertEqual(rec1[0:4], b"DRID")
        self.assertEqual(struct.unpack_from("<H", rec1, 4)[0], 2)
        self.assertEqual(rec1[6:8], b"\x00\x00")
        self.assertEqual(rec1[16] & 0x03, 0x02)  # locally administered unicast MAC
        self.assertEqual(rec1[22:28], b"\x00" * 6)
        self.assertEqual(rec1[55:60], b"\x00" * 5)
        self.assertEqual(struct.unpack_from("<I", rec1, 60)[0], zlib.crc32(rec1[:60]) & 0xFFFFFFFF)

        # Corrupting 1 bit must fail CRC validation
        bad = bytearray(rec1)
        bad[10] ^= 0x01
        with self.assertRaises(ValueError):
            setup_p17.validate_drid_v2(bytes(bad))

    def test_live_setup_creates_0700_and_never_touches_protected_partitions(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td))
            kdir, ksums = create_payload_kit(Path(td))
            executed_cmds: list[str] = []
            created_p17 = {"done": False}
            pushed_id_sha = {"sha": ""}

            p16_sectors = (328 * GIB) // SECTOR
            p16_first = 38350592
            p16_last = p16_first + p16_sectors - 1
            p16_new_last, p17_start, p17_end = setup_p17.compute_p16_p17_lba(p16_first, p16_last)

            def fake_run(cmd, **kwargs):
                executed_cmds.append(" ".join(cmd))
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    m = {
                        "ro.product.model": "OPD2515",
                        "ro.product.device": "OP6548L1",
                        "ro.boot.flash.locked": "0",
                        "ro.boot.verifiedbootstate": "orange",
                    }
                    return cp(m.get(cmd[-1], "") + "\n")
                if "push" in cmd:
                    src = Path(cmd[cmd.index("push") + 1])
                    dst = cmd[cmd.index("push") + 2]
                    if dst.endswith("/IDENTITY.BIN"):
                        pushed_id_sha["sha"] = sha256_b(src.read_bytes())
                    return cp("pushed\n")
                s = cmd[-1]
                if "su -c id" in s:
                    return cp("uid=0(root)\n")
                if "blockdev --getsize64" in s:
                    return cp("509272391680\n4096\n")
                if "sgdisk --info=16" in s:
                    return cp(make_sgdisk_info(16, "unixnu", "0FC63DAF-8483-4772-8E79-3D69D8477DE4", p16_first, p16_last))
                if "sgdisk --info=17" in s:
                    if created_p17["done"]:
                        return cp(make_sgdisk_info(17, "unixnu_esp", setup_p17.ALLOWED_P17_TYPE_GUID, p17_start, p17_end))
                    return cp("Partition #17 does not exist.\n")
                if "--typecode=17:0700" in s:
                    created_p17["done"] = True
                    return cp("No problems found. 0 free sectors.\n")
                if "NOT_EXPOSED" in s:
                    return cp("/dev/block/by-name/unixnu_esp\n")
                if "drop_caches" in s:
                    lines = [
                        "IDENTITY_BEFORE=MISSING",
                        f"{ksums['UniXNU.efi']}  EFI/BOOT/BOOTAA64.EFI",
                        f"{ksums['UniXNU.efi']}  EFI/UniXNU/UniXNU.efi",
                        f"{ksums['DarwinBoot.efi']}  EFI/UniXNU/Drivers/DarwinBoot.efi",
                        f"{ksums['unixnu.toml']}  EFI/UniXNU/unixnu.toml",
                        f"{pushed_id_sha['sha']}  EFI/UniXNU/IDENTITY.BIN",
                        f"{ksums['scratch-data.img']}  EFI/UniXNU/Payloads/scratch-data.img",
                        f"{ksums['kernel-stable.macho']}  EFI/UniXNU/Payloads/kernel-stable.macho",
                        f"{ksums['kernel-stable.macho.adt']}  EFI/UniXNU/Payloads/kernel-stable.macho.adt",
                        f"{ksums['kernel-stable.macho.gpuaddon']}  EFI/UniXNU/Payloads/kernel-stable.macho.gpuaddon",
                        f"{ksums['kernel-stable.macho.trustcache']}  EFI/UniXNU/Payloads/kernel-stable.macho.trustcache",
                        f"{ksums['kernel-stable.macho']}  EFI/UniXNU/Payloads/kernel-next.macho",
                        f"{ksums['kernel-stable.macho.adt']}  EFI/UniXNU/Payloads/kernel-next.macho.adt",
                        f"{ksums['kernel-stable.macho.gpuaddon']}  EFI/UniXNU/Payloads/kernel-next.macho.gpuaddon",
                        f"{ksums['kernel-stable.macho.trustcache']}  EFI/UniXNU/Payloads/kernel-next.macho.trustcache",
                    ]
                    return cp("\n".join(lines) + "\n")
                if "BOOTENTRIES" in s:
                    return cp(f"{ksums['UniXNU.efi']}  /mnt/vendor/persist/efisp/UniXNU.efi\n")
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_run):
                code, rep = setup_p17.run_setup(backup_dir=bdir, payload_dir=kdir)

            self.assertEqual(code, setup_p17.EXIT_OK, rep)
            self.assertTrue(rep["ok"])
            joined = "\n".join(executed_cmds)
            self.assertIn("--typecode=17:0700", joined)
            self.assertIn("sgdisk --verify /dev/block/sda", joined)
            self.assertIn("-F 32 -S 4096", joined)
            self.assertIn("iPadOS 27:UniXNU.efi", joined)
            # Ironclad redline: NEVER touch sde88, boot_a, abl_, xbl_, userdata, or EF00
            for forbidden in ("/dev/block/sde88", "boot_a", "abl_a", "abl_b", "xbl_", "userdata", "EF00"):
                self.assertNotIn(forbidden, joined)

    def test_fresh_setup_corrupted_identity_bin_cold_read_fails_exit_4(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td))
            kdir, ksums = create_payload_kit(Path(td))
            created_p17 = {"done": False}
            p16_first = 38350592
            p16_last = p16_first + (328 * GIB) // SECTOR - 1
            _, p17_start, p17_end = setup_p17.compute_p16_p17_lba(p16_first, p16_last)

            def fake_run(cmd, **kwargs):
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    m = {
                        "ro.product.model": "OPD2515",
                        "ro.product.device": "OP6548L1",
                        "ro.boot.flash.locked": "0",
                        "ro.boot.verifiedbootstate": "orange",
                    }
                    return cp(m.get(cmd[-1], "") + "\n")
                if "push" in cmd:
                    return cp("pushed\n")
                s = cmd[-1]
                if "su -c id" in s:
                    return cp("uid=0(root)\n")
                if "blockdev --getsize64" in s:
                    return cp(f"{DEFAULT_512G_BYTES}\n4096\n")
                if "sgdisk --info=16" in s:
                    return cp(make_sgdisk_info(16, "unixnu", "0FC63DAF-8483-4772-8E79-3D69D8477DE4", p16_first, p16_last))
                if "sgdisk --info=17" in s:
                    if created_p17["done"]:
                        return cp(make_sgdisk_info(17, "unixnu_esp", setup_p17.ALLOWED_P17_TYPE_GUID, p17_start, p17_end))
                    return cp("Partition #17 does not exist.\n")
                if "--typecode=17:0700" in s:
                    created_p17["done"] = True
                    return cp("No problems found.\n")
                if "NOT_EXPOSED" in s:
                    return cp("/dev/block/sda17\n")
                if "drop_caches" in s:
                    lines = [
                        "IDENTITY_BEFORE=MISSING",
                        f"{ksums['UniXNU.efi']}  EFI/BOOT/BOOTAA64.EFI",
                        f"{ksums['UniXNU.efi']}  EFI/UniXNU/UniXNU.efi",
                        f"{ksums['DarwinBoot.efi']}  EFI/UniXNU/Drivers/DarwinBoot.efi",
                        f"{ksums['unixnu.toml']}  EFI/UniXNU/unixnu.toml",
                        f"{'f' * 64}  EFI/UniXNU/IDENTITY.BIN",  # Corrupted cold read!
                        f"{ksums['scratch-data.img']}  EFI/UniXNU/Payloads/scratch-data.img",
                        f"{ksums['kernel-stable.macho']}  EFI/UniXNU/Payloads/kernel-stable.macho",
                        f"{ksums['kernel-stable.macho.adt']}  EFI/UniXNU/Payloads/kernel-stable.macho.adt",
                        f"{ksums['kernel-stable.macho.gpuaddon']}  EFI/UniXNU/Payloads/kernel-stable.macho.gpuaddon",
                        f"{ksums['kernel-stable.macho.trustcache']}  EFI/UniXNU/Payloads/kernel-stable.macho.trustcache",
                        f"{ksums['kernel-stable.macho']}  EFI/UniXNU/Payloads/kernel-next.macho",
                        f"{ksums['kernel-stable.macho.adt']}  EFI/UniXNU/Payloads/kernel-next.macho.adt",
                        f"{ksums['kernel-stable.macho.gpuaddon']}  EFI/UniXNU/Payloads/kernel-next.macho.gpuaddon",
                        f"{ksums['kernel-stable.macho.trustcache']}  EFI/UniXNU/Payloads/kernel-next.macho.trustcache",
                    ]
                    return cp("\n".join(lines) + "\n")
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_run):
                code, rep = setup_p17.run_setup(backup_dir=bdir, payload_dir=kdir)
            self.assertEqual(code, setup_p17.EXIT_INTEGRITY, rep)
            self.assertIn("IDENTITY.BIN", rep["error"])

    def test_two_phase_reboot_when_sda17_not_exposed_then_resume_format_p17(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td))
            kdir, ksums = create_payload_kit(Path(td))
            p16_first = 38350592
            p16_last = p16_first + (328 * GIB) // SECTOR - 1
            _, p17_start, p17_end = setup_p17.compute_p16_p17_lba(p16_first, p16_last)

            # Phase 1: sgdisk succeeds, but Android kernel has not exposed sda17 yet (BLKRRPART EBUSY)
            phase1_cmds: list[str] = []
            created_p17 = {"done": False}

            def fake_phase1(cmd, **kwargs):
                phase1_cmds.append(" ".join(cmd))
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    m = {
                        "ro.product.model": "OPD2515",
                        "ro.product.device": "OP6548L1",
                        "ro.boot.flash.locked": "0",
                        "ro.boot.verifiedbootstate": "orange",
                    }
                    return cp(m.get(cmd[-1], "") + "\n")
                s = cmd[-1]
                if "su -c id" in s:
                    return cp("uid=0(root)\n")
                if "blockdev --getsize64" in s:
                    return cp(f"{DEFAULT_512G_BYTES}\n4096\n")
                if "sgdisk --info=16" in s:
                    return cp(make_sgdisk_info(16, "unixnu", "0FC63DAF-8483-4772-8E79-3D69D8477DE4", p16_first, p16_last))
                if "sgdisk --info=17" in s:
                    if created_p17["done"]:
                        return cp(make_sgdisk_info(17, "unixnu_esp", setup_p17.ALLOWED_P17_TYPE_GUID, p17_start, p17_end))
                    return cp("Partition #17 does not exist.\n")
                if "--typecode=17:0700" in s:
                    created_p17["done"] = True
                    return cp("No problems found.\n")
                if "NOT_EXPOSED" in s:
                    return cp("NOT_EXPOSED\n")
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_phase1):
                c1, r1 = setup_p17.run_setup(backup_dir=bdir, payload_dir=kdir)
            self.assertEqual(c1, setup_p17.EXIT_OK, r1)
            self.assertTrue(r1["reboot_required"])
            self.assertFalse(r1["completed"])
            self.assertIn("--skip-partition --format-p17", r1["resume_command"])
            self.assertNotIn("mkfs.vfat", "\n".join(phase1_cmds))

            # Phase 2: After adb reboot, sda17 is exposed -> resume with --skip-partition --format-p17
            phase2_cmds: list[str] = []
            pushed_id_sha = {"sha": ""}

            def fake_phase2(cmd, **kwargs):
                phase2_cmds.append(" ".join(cmd))
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    m = {
                        "ro.product.model": "OPD2515",
                        "ro.product.device": "OP6548L1",
                        "ro.boot.flash.locked": "0",
                        "ro.boot.verifiedbootstate": "orange",
                    }
                    return cp(m.get(cmd[-1], "") + "\n")
                if "push" in cmd:
                    src = Path(cmd[cmd.index("push") + 1])
                    dst = cmd[cmd.index("push") + 2]
                    if dst.endswith("/IDENTITY.BIN"):
                        pushed_id_sha["sha"] = sha256_b(src.read_bytes())
                    return cp("pushed\n")
                s = cmd[-1]
                if "su -c id" in s:
                    return cp("uid=0(root)\n")
                if "blockdev --getsize64" in s:
                    return cp(f"{DEFAULT_512G_BYTES}\n4096\n")
                if "sgdisk --info=16" in s:
                    return cp(make_sgdisk_info(16, "unixnu", "0FC63DAF-8483-4772-8E79-3D69D8477DE4", p16_first, p17_start - 1))
                if "sgdisk --info=17" in s:
                    return cp(make_sgdisk_info(17, "unixnu_esp", setup_p17.ALLOWED_P17_TYPE_GUID, p17_start, p17_end))
                if "NOT_EXPOSED" in s:
                    return cp("/dev/block/by-name/unixnu_esp\n")
                if "drop_caches" in s:
                    lines = [
                        "IDENTITY_BEFORE=MISSING",
                        f"{ksums['UniXNU.efi']}  EFI/BOOT/BOOTAA64.EFI",
                        f"{ksums['UniXNU.efi']}  EFI/UniXNU/UniXNU.efi",
                        f"{ksums['DarwinBoot.efi']}  EFI/UniXNU/Drivers/DarwinBoot.efi",
                        f"{ksums['unixnu.toml']}  EFI/UniXNU/unixnu.toml",
                        f"{pushed_id_sha['sha']}  EFI/UniXNU/IDENTITY.BIN",
                        f"{ksums['scratch-data.img']}  EFI/UniXNU/Payloads/scratch-data.img",
                        f"{ksums['kernel-stable.macho']}  EFI/UniXNU/Payloads/kernel-stable.macho",
                        f"{ksums['kernel-stable.macho.adt']}  EFI/UniXNU/Payloads/kernel-stable.macho.adt",
                        f"{ksums['kernel-stable.macho.gpuaddon']}  EFI/UniXNU/Payloads/kernel-stable.macho.gpuaddon",
                        f"{ksums['kernel-stable.macho.trustcache']}  EFI/UniXNU/Payloads/kernel-stable.macho.trustcache",
                        f"{ksums['kernel-stable.macho']}  EFI/UniXNU/Payloads/kernel-next.macho",
                        f"{ksums['kernel-stable.macho.adt']}  EFI/UniXNU/Payloads/kernel-next.macho.adt",
                        f"{ksums['kernel-stable.macho.gpuaddon']}  EFI/UniXNU/Payloads/kernel-next.macho.gpuaddon",
                        f"{ksums['kernel-stable.macho.trustcache']}  EFI/UniXNU/Payloads/kernel-next.macho.trustcache",
                    ]
                    return cp("\n".join(lines) + "\n")
                if "BOOTENTRIES" in s:
                    return cp(f"{ksums['UniXNU.efi']}  /mnt/vendor/persist/efisp/UniXNU.efi\n")
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_phase2):
                c2, r2 = setup_p17.run_setup(backup_dir=bdir, payload_dir=kdir, skip_partition=True, format_p17=True)
            self.assertEqual(c2, setup_p17.EXIT_OK, r2)
            self.assertTrue(r2["completed"])
            self.assertFalse(r2["reboot_required"])
            self.assertIn("mkfs.vfat -F 32 -S 4096", "\n".join(phase2_cmds))
            self.assertIn("newfs_msdos -F 32 -S 4096 -c 1 -L UNIXNU_ESP", "\n".join(phase2_cmds))
            self.assertIn("tail -c 1 /mnt/vendor/persist/efisp/BOOTENTRIES | wc -l", "\n".join(phase2_cmds))
            self.assertNotIn("sgdisk --delete=16", "\n".join(phase2_cmds))

    def test_256gb_118g_p16_passes_headroom_without_explicit_data_gib(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td), total_lba=DEFAULT_256G_LBA)
            kdir, _ = create_payload_kit(Path(td))
            p16_first = 20000000
            p16_last = p16_first + (118 * GIB) // SECTOR - 1
            _, p17_start, p17_end = setup_p17.compute_p16_p17_lba(p16_first, p16_last)
            created_p17 = {"done": False}

            def fake_run(cmd, **kwargs):
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    m = {
                        "ro.product.model": "OPD2515",
                        "ro.product.device": "OP6548L1",
                        "ro.boot.flash.locked": "0",
                        "ro.boot.verifiedbootstate": "orange",
                    }
                    return cp(m.get(cmd[-1], "") + "\n")
                s = cmd[-1]
                if "su -c id" in s:
                    return cp("uid=0(root)\n")
                if "blockdev --getsize64" in s:
                    return cp(f"{DEFAULT_256G_BYTES}\n4096\n")
                if "sgdisk --info=16" in s:
                    return cp(make_sgdisk_info(16, "unixnu", "0FC63DAF-8483-4772-8E79-3D69D8477DE4", p16_first, p16_last))
                if "sgdisk --info=17" in s:
                    if created_p17["done"]:
                        return cp(make_sgdisk_info(17, "unixnu_esp", setup_p17.ALLOWED_P17_TYPE_GUID, p17_start, p17_end))
                    return cp("Partition #17 does not exist.\n")
                if "--typecode=17:0700" in s:
                    created_p17["done"] = True
                    return cp("No problems found.\n")
                if "NOT_EXPOSED" in s:
                    return cp("NOT_EXPOSED\n")
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_run):
                code, rep = setup_p17.run_setup(backup_dir=bdir, payload_dir=kdir, data_gib=None)
            self.assertEqual(code, setup_p17.EXIT_OK, rep)
            self.assertEqual(rep["target_data_gib"], 96)

    def test_skip_partition_format_p17_refuses_wrong_name_or_ef00(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td))
            kdir, _ = create_payload_kit(Path(td))
            p16_first = 38350592
            p16_last = p16_first + (327 * GIB) // SECTOR - 1
            for bad_name, bad_guid in (
                ("other_part", setup_p17.ALLOWED_P17_TYPE_GUID),
                ("unixnu_esp", setup_p17.FORBIDDEN_EF00_GUID),
            ):
                cmds: list[str] = []

                def fake_run(cmd, **kwargs):
                    cmds.append(" ".join(cmd))
                    if "get-state" in cmd:
                        return cp("device\n")
                    if "getprop" in cmd:
                        m = {
                            "ro.product.model": "OPD2515",
                            "ro.product.device": "OP6548L1",
                            "ro.boot.flash.locked": "0",
                            "ro.boot.verifiedbootstate": "orange",
                        }
                        return cp(m.get(cmd[-1], "") + "\n")
                    s = cmd[-1]
                    if "su -c id" in s:
                        return cp("uid=0(root)\n")
                    if "blockdev --getsize64" in s:
                        return cp(f"{DEFAULT_512G_BYTES}\n4096\n")
                    if "sgdisk --info=16" in s:
                        return cp(make_sgdisk_info(16, "unixnu", "0FC63DAF-8483-4772-8E79-3D69D8477DE4", p16_first, p16_last))
                    if "sgdisk --info=17" in s:
                        return cp(make_sgdisk_info(17, bad_name, bad_guid, p16_last + 1, p16_last + 131072))
                    return cp("")

                with mock.patch.object(subprocess, "run", side_effect=fake_run):
                    code, _ = setup_p17.run_setup(
                        backup_dir=bdir, payload_dir=kdir, skip_partition=True, format_p17=True
                    )
                self.assertEqual(code, setup_p17.EXIT_SAFETY)
                self.assertNotIn("mkfs", "\n".join(cmds))

    def test_skip_partition_detects_altered_preserved_identity_bin(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td))
            kdir, ksums = create_payload_kit(Path(td))
            p16_first = 38350592
            p16_last = p16_first + (327 * GIB) // SECTOR - 1

            def fake_run(cmd, **kwargs):
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    m = {
                        "ro.product.model": "OPD2515",
                        "ro.product.device": "OP6548L1",
                        "ro.boot.flash.locked": "0",
                        "ro.boot.verifiedbootstate": "orange",
                    }
                    return cp(m.get(cmd[-1], "") + "\n")
                if "push" in cmd:
                    return cp("pushed\n")
                s = cmd[-1]
                if "su -c id" in s:
                    return cp("uid=0(root)\n")
                if "blockdev --getsize64" in s:
                    return cp(f"{DEFAULT_512G_BYTES}\n4096\n")
                if "sgdisk --info=16" in s:
                    return cp(make_sgdisk_info(16, "unixnu", "0FC63DAF-8483-4772-8E79-3D69D8477DE4", p16_first, p16_last))
                if "sgdisk --info=17" in s:
                    return cp(make_sgdisk_info(17, "unixnu_esp", setup_p17.ALLOWED_P17_TYPE_GUID, p16_last + 1, p16_last + 131072))
                if "NOT_EXPOSED" in s:
                    return cp("/dev/block/by-name/unixnu_esp\n")
                if "drop_caches" in s:
                    lines = [
                        f"IDENTITY_BEFORE={'a' * 64}",
                        f"{ksums['UniXNU.efi']}  EFI/BOOT/BOOTAA64.EFI",
                        f"{ksums['UniXNU.efi']}  EFI/UniXNU/UniXNU.efi",
                        f"{ksums['DarwinBoot.efi']}  EFI/UniXNU/Drivers/DarwinBoot.efi",
                        f"{ksums['unixnu.toml']}  EFI/UniXNU/unixnu.toml",
                        f"{'b' * 64}  EFI/UniXNU/IDENTITY.BIN",  # Altered vs IDENTITY_BEFORE!
                        f"{ksums['scratch-data.img']}  EFI/UniXNU/Payloads/scratch-data.img",
                        f"{ksums['kernel-stable.macho']}  EFI/UniXNU/Payloads/kernel-stable.macho",
                        f"{ksums['kernel-stable.macho.adt']}  EFI/UniXNU/Payloads/kernel-stable.macho.adt",
                        f"{ksums['kernel-stable.macho.gpuaddon']}  EFI/UniXNU/Payloads/kernel-stable.macho.gpuaddon",
                        f"{ksums['kernel-stable.macho.trustcache']}  EFI/UniXNU/Payloads/kernel-stable.macho.trustcache",
                        f"{ksums['kernel-stable.macho']}  EFI/UniXNU/Payloads/kernel-next.macho",
                        f"{ksums['kernel-stable.macho.adt']}  EFI/UniXNU/Payloads/kernel-next.macho.adt",
                        f"{ksums['kernel-stable.macho.gpuaddon']}  EFI/UniXNU/Payloads/kernel-next.macho.gpuaddon",
                        f"{ksums['kernel-stable.macho.trustcache']}  EFI/UniXNU/Payloads/kernel-next.macho.trustcache",
                    ]
                    return cp("\n".join(lines) + "\n")
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_run):
                code, rep = setup_p17.run_setup(backup_dir=bdir, payload_dir=kdir, skip_partition=True)
            self.assertEqual(code, setup_p17.EXIT_INTEGRITY, rep)
            self.assertIn("alteration", rep["error"])


class TestAtomicUpgradeP17(unittest.TestCase):
    def _mock_upgrade_adb(
        self,
        expected_sums: dict[str, str],
        corrupt_cold_key: str | None = None,
        identity_before: str = "a" * 64,
        identity_after: str | None = None,
    ):
        id_after = identity_before if identity_after is None else identity_after
        recorded: list[str] = []

        def fake_run(cmd, **kwargs):
            recorded.append(" ".join(cmd))
            if "get-state" in cmd:
                return cp("device\n")
            if "getprop" in cmd:
                m = {
                    "ro.product.model": "OPD2515",
                    "ro.product.device": "OP6548L1",
                    "ro.boot.flash.locked": "0",
                    "ro.boot.verifiedbootstate": "orange",
                }
                return cp(m.get(cmd[-1], "") + "\n")
            if "push" in cmd:
                return cp("pushed\n")
            s = cmd[-1]
            if "su -c id" in s:
                return cp("uid=0(root)\n")
            if "sgdisk --info=17" in s:
                return cp(make_sgdisk_info(17, "unixnu_esp", upgrade_p17.ALLOWED_P17_GUID, 1000, 132071))
            if "cd /data/local/tmp/opd2515-upgrade && sha256sum" in s:
                return cp("\n".join(f"{v}  {k}" for k, v in expected_sums.items()) + "\n")
            if "drop_caches" in s:
                lines = [f"IDENTITY_BEFORE={identity_before}", f"IDENTITY_AFTER={id_after}"]
                for name, digest in expected_sums.items():
                    rel = "EFI/UniXNU/unixnu.toml" if name == "unixnu.toml" else f"EFI/UniXNU/Payloads/{name}"
                    out_d = ("0" * 64) if name == corrupt_cold_key else digest
                    lines.append(f"{out_d}  {rel}")
                return cp("\n".join(lines) + "\n")
            return cp("")

        return fake_run, recorded

    def test_rejects_boot_guard_and_10bit_before_adb(self):
        with tempfile.TemporaryDirectory() as td:
            bad_bg = TEMPLATE_TOML.read_text(encoding="utf-8") + '\n[boot_extra]\nboot_guard_platform = "opd2515"\n'
            udir, _ = create_upgrade_dir(Path(td), toml_text=bad_bg)
            with mock.patch.object(subprocess, "run") as m_run:
                code, rep = upgrade_p17.run_upgrade(upgrade_dir=udir)
            self.assertEqual(code, upgrade_p17.EXIT_SAFETY)
            self.assertIn("Boot Guard", rep["error"])
            m_run.assert_not_called()

        with tempfile.TemporaryDirectory() as td:
            bad_10 = TEMPLATE_TOML.read_text(encoding="utf-8").replace("fb-bgra=1", "fb-bgra=1 fb-10bit=1")
            udir, _ = create_upgrade_dir(Path(td), toml_text=bad_10)
            with mock.patch.object(subprocess, "run") as m_run:
                code, _ = upgrade_p17.run_upgrade(upgrade_dir=udir, allow_10bit=False)
            self.assertEqual(code, upgrade_p17.EXIT_SAFETY)
            m_run.assert_not_called()

    def test_atomic_upgrade_rotate_and_cold_verify_passes(self):
        with tempfile.TemporaryDirectory() as td:
            udir, sums = create_upgrade_dir(Path(td))
            fake, cmds = self._mock_upgrade_adb(sums)
            with mock.patch.object(subprocess, "run", side_effect=fake):
                code, rep = upgrade_p17.run_upgrade(upgrade_dir=udir, rotate_to_next=True)
            self.assertEqual(code, upgrade_p17.EXIT_OK, rep)
            self.assertTrue(rep["ok"])
            self.assertTrue(rep["identity_check"]["untouched"])
            joined = "\n".join(cmds)
            self.assertIn("kernel-next.macho.tmp", joined)
            self.assertIn("echo 3 > /proc/sys/vm/drop_caches", joined)
            self.assertIn("mount -t vfat -o ro", joined)

    def test_cold_read_sha_mismatch_fails_with_exit_4(self):
        with tempfile.TemporaryDirectory() as td:
            udir, sums = create_upgrade_dir(Path(td))
            fake, _ = self._mock_upgrade_adb(sums, corrupt_cold_key="kernel-stable.macho")
            with mock.patch.object(subprocess, "run", side_effect=fake):
                code, rep = upgrade_p17.run_upgrade(upgrade_dir=udir)
            self.assertEqual(code, upgrade_p17.EXIT_INTEGRITY)
            self.assertIn("COLD-READ SHA-256 MISMATCH", rep["error"])

    def test_identity_bin_tamper_fails_with_exit_4(self):
        with tempfile.TemporaryDirectory() as td:
            udir, sums = create_upgrade_dir(Path(td))
            fake, _ = self._mock_upgrade_adb(sums, identity_before="a" * 64, identity_after="b" * 64)
            with mock.patch.object(subprocess, "run", side_effect=fake):
                code, rep = upgrade_p17.run_upgrade(upgrade_dir=udir)
            self.assertEqual(code, upgrade_p17.EXIT_INTEGRITY)
            self.assertIn("IDENTITY.BIN", rep["error"])

    def test_atomic_upgrade_with_optional_vroot_rotates_and_cold_verifies_6_of_6(self):
        with tempfile.TemporaryDirectory() as td:
            udir, sums = create_upgrade_dir(Path(td), include_vroot=True)
            self.assertEqual(len(sums), 6)
            fake, cmds = self._mock_upgrade_adb(sums)
            with mock.patch.object(subprocess, "run", side_effect=fake):
                code, rep = upgrade_p17.run_upgrade(upgrade_dir=udir, rotate_to_next=True)
            self.assertEqual(code, upgrade_p17.EXIT_OK, rep)
            self.assertTrue(rep["ok"])
            self.assertIn("kernel-stable.macho.vroot", rep["files"])
            self.assertTrue(rep["files"]["kernel-stable.macho.vroot"]["cold_verified"])
            joined = "\n".join(cmds)
            self.assertIn("kernel-next.macho.vroot.tmp", joined)
            self.assertIn("kernel-stable.macho.vroot.tmp", joined)
            self.assertIn("6/6", upgrade_p17.format_human(rep))

    def test_optional_vroot_unlisted_or_missing_when_listed_fails(self):
        with tempfile.TemporaryDirectory() as td:
            # Case 1: .vroot file present on disk, but NOT in SHA256SUMS.txt -> EXIT_SAFETY
            udir1, _ = create_upgrade_dir(Path(td) / "c1", include_vroot=False)
            (udir1 / "kernel-stable.macho.vroot").write_bytes(b"UNLISTED_VROOT")
            c1, r1 = upgrade_p17.run_upgrade(upgrade_dir=udir1, dry_run=True)
            self.assertEqual(c1, upgrade_p17.EXIT_SAFETY, r1)
            self.assertIn("not listed", r1["error"])

            # Case 2: .vroot listed in SHA256SUMS.txt, but missing on disk -> EXIT_USAGE
            udir2, _ = create_upgrade_dir(Path(td) / "c2", include_vroot=True)
            (udir2 / "kernel-stable.macho.vroot").unlink()
            c2, r2 = upgrade_p17.run_upgrade(upgrade_dir=udir2, dry_run=True)
            self.assertEqual(c2, upgrade_p17.EXIT_USAGE, r2)
            self.assertIn("Missing upgrade file listed", r2["error"])


class TestRollbackFactory(unittest.TestCase):
    def test_refuses_corrupt_backup_sha_before_adb(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td))
            (bdir / "efisp-sde88.bin").write_bytes(b"CORRUPTED_SDE88")
            with mock.patch.object(subprocess, "run") as m_run:
                code, rep = rollback.run_rollback(backup_dir=bdir)
            self.assertEqual(code, rollback.EXIT_INTEGRITY)
            self.assertIn("SHA-256 mismatch", rep["error"])
            m_run.assert_not_called()

    def test_refuses_missing_backup_file_before_adb(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, _ = create_verified_backup_dir(Path(td))
            (bdir / "sda-gpt-backup.bin").unlink()
            with mock.patch.object(subprocess, "run") as m_run:
                code, _ = rollback.run_rollback(backup_dir=bdir)
            self.assertEqual(code, rollback.EXIT_SAFETY)
            m_run.assert_not_called()

    def test_live_rollback_verifies_readback_and_never_touches_sde88_or_userdata(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, _, sums = create_verified_backup_dir(Path(td))
            cmds: list[str] = []

            def fake_run(cmd, **kwargs):
                cmds.append(" ".join(cmd))
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    m = {
                        "ro.product.model": "OPD2515",
                        "ro.product.device": "OP6548L1",
                        "ro.boot.flash.locked": "0",
                        "ro.boot.verifiedbootstate": "orange",
                    }
                    return cp(m.get(cmd[-1], "") + "\n")
                if "push" in cmd:
                    return cp("pushed\n")
                s = cmd[-1]
                if "su -c id" in s:
                    return cp("uid=0(root)\n")
                if "blockdev --getsize64" in s:
                    return cp("509272391680\n4096\n")
                if "sha256sum sda-gpt-primary.bin" in s:
                    return cp(
                        f"{sums['sda-gpt-primary.bin']}  sda-gpt-primary.bin\n"
                        f"{sums['sda-gpt-backup.bin']}  sda-gpt-backup.bin\n"
                        f"{sums['BOOTENTRIES.orig']}  BOOTENTRIES.orig\n"
                    )
                if "rm -f /mnt/vendor/persist/efisp/UniXNU.efi" in s:
                    return cp(
                        f"{sums['sda-gpt-primary.bin']}  sda-gpt-primary.bin\n"
                        f"{sums['sda-gpt-backup.bin']}  sda-gpt-backup.bin\n"
                        f"{sums['BOOTENTRIES.orig']}  BOOTENTRIES.orig\n"
                        "UNIXNU_REMOVED=1\n"
                    )
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_run):
                code, rep = rollback.run_rollback(backup_dir=bdir)

            self.assertEqual(code, rollback.EXIT_OK, rep)
            self.assertTrue(rep["ok"])
            self.assertTrue(rep["unixnu_efi_removed"])
            joined = "\n".join(cmds)
            self.assertIn("seek=124334075", joined)
            self.assertIn("seek=0", joined)
            self.assertIn("rm -f /mnt/vendor/persist/efisp/UniXNU.efi", joined)
            for forbidden in ("sde88", "userdata", "SHNGDATA", "boot_a", "abl_"):
                self.assertNotIn(forbidden, joined)

    def test_refuses_cross_sku_256g_backup_on_512g_device_zero_writes(self):
        with tempfile.TemporaryDirectory() as td:
            # Valid 256 GB backup with valid UEFI GPT CRC headers
            bdir, _, _ = create_verified_backup_dir(Path(td), total_lba=DEFAULT_256G_LBA)
            cmds: list[str] = []

            def fake_run(cmd, **kwargs):
                cmds.append(" ".join(cmd))
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    m = {
                        "ro.product.model": "OPD2515",
                        "ro.product.device": "OP6548L1",
                        "ro.boot.flash.locked": "0",
                        "ro.boot.verifiedbootstate": "orange",
                    }
                    return cp(m.get(cmd[-1], "") + "\n")
                s = cmd[-1]
                if "su -c id" in s:
                    return cp("uid=0(root)\n")
                if "blockdev --getsize64" in s:
                    # Connected device is a 512 GB OPD2515!
                    return cp(f"{DEFAULT_512G_BYTES}\n4096\n")
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_run):
                code, rep = rollback.run_rollback(backup_dir=bdir)

            self.assertEqual(code, rollback.EXIT_SAFETY, rep)
            self.assertIn("Cross-SKU", rep["error"])
            joined = "\n".join(cmds)
            self.assertNotIn("dd if=", joined)
            self.assertNotIn(" push ", joined)

    def test_refuses_corrupt_gpt_header_crc_before_adb(self):
        with tempfile.TemporaryDirectory() as td:
            bdir, blobs, _ = create_verified_backup_dir(Path(td))
            bad_primary = bytearray(blobs["sda-gpt-primary.bin"])
            bad_primary[SECTOR + 24] ^= 0xFF  # Corrupt header field without recomputing GPT CRC
            (bdir / "sda-gpt-primary.bin").write_bytes(bytes(bad_primary))
            # Recompute SHA256SUMS.txt so file SHA passes, isolating the GPT header CRC gate
            blobs["sda-gpt-primary.bin"] = bytes(bad_primary)
            (bdir / "SHA256SUMS.txt").write_text(
                "\n".join(f"{sha256_b(v)}  {k}" for k, v in blobs.items()) + "\n", encoding="utf-8"
            )
            with mock.patch.object(subprocess, "run") as m_run:
                code, rep = rollback.run_rollback(backup_dir=bdir)
            self.assertEqual(code, rollback.EXIT_INTEGRITY, rep)
            self.assertIn("CRC-32 mismatch", rep["error"])
            m_run.assert_not_called()


def make_tar_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in entries.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def make_synthetic_fat32(files: dict[str, bytes], bytes_per_sector: int = 512, sectors_per_cluster: int = 1) -> bytes:
    """Build a genuine FAT32 filesystem image in pure Python with VFAT LFNs & nested directories."""
    cluster_size = bytes_per_sector * sectors_per_cluster
    reserved_sectors = 4
    num_fats = 2
    fat_sectors = 4
    total_clusters = 128

    fat = [0] * ((fat_sectors * bytes_per_sector) // 4)
    fat[0] = 0x0FFFFFF8
    fat[1] = 0x0FFFFFFF
    next_free = [2]
    cluster_data: dict[int, bytearray] = {}

    def alloc_chain(data: bytes) -> int:
        if not data:
            c = next_free[0]
            next_free[0] += 1
            fat[c] = 0x0FFFFFFF
            cluster_data[c] = bytearray(cluster_size)
            return c
        n_clusters = (len(data) + cluster_size - 1) // cluster_size
        first = next_free[0]
        for i in range(n_clusters):
            c = next_free[0]
            next_free[0] += 1
            chunk = data[i * cluster_size:(i + 1) * cluster_size]
            buf = bytearray(cluster_size)
            buf[:len(chunk)] = chunk
            cluster_data[c] = buf
            fat[c] = (c + 1) if (i + 1 < n_clusters) else 0x0FFFFFFF
        return first

    # Build directory tree structure: node = {"dirs": {name: node}, "files": {name: bytes}}
    root_node: dict = {"dirs": {}, "files": {}}
    for rel_path, blob in files.items():
        parts = [p for p in rel_path.strip("/").split("/") if p]
        cur = root_node
        for d in parts[:-1]:
            cur = cur["dirs"].setdefault(d, {"dirs": {}, "files": {}})
        cur["files"][parts[-1]] = blob

    def encode_lfn_and_short(name: str, short_idx: int, is_dir: bool, first_cluster: int, size: int) -> bytes:
        # Generate deterministic valid 8.3 alias
        base_clean = re.sub(r"[^A-Z0-9]", "", name.upper())[:6] or "FILE"
        short11 = f"{base_clean[:6]}~{short_idx % 9 + 1}".ljust(8)[:8].encode("ascii") + b"BIN"
        chk = extract_esp._short_name_checksum(short11)
        out = bytearray()
        # Split name into 13-char LFN chunks
        u16 = [ord(ch) for ch in name]
        if len(u16) % 13 != 0:
            u16.append(0x0000)
        while len(u16) % 13 != 0:
            u16.append(0xFFFF)
        chunks = [u16[i:i + 13] for i in range(0, len(u16), 13)]
        for seq_rev in range(len(chunks), 0, -1):
            codes = chunks[seq_rev - 1]
            ent = bytearray(32)
            ent[0] = seq_rev | (0x40 if seq_rev == len(chunks) else 0x00)
            ent[11] = 0x0F
            ent[13] = chk
            positions = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30]
            for pos, code in zip(positions, codes):
                struct.pack_into("<H", ent, pos, code)
            out.extend(ent)
        s_ent = bytearray(32)
        s_ent[0:11] = short11
        s_ent[11] = 0x10 if is_dir else 0x20
        struct.pack_into("<H", s_ent, 20, (first_cluster >> 16) & 0xFFFF)
        struct.pack_into("<H", s_ent, 26, first_cluster & 0xFFFF)
        struct.pack_into("<I", s_ent, 28, 0 if is_dir else size)
        out.extend(s_ent)
        return bytes(out)

    def write_dir(node: dict) -> int:
        raw_dir = bytearray()
        idx = 0
        for dname, child in sorted(node["dirs"].items()):
            c_cluster = write_dir(child)
            raw_dir.extend(encode_lfn_and_short(dname, idx, True, c_cluster, 0))
            idx += 1
        for fname, blob in sorted(node["files"].items()):
            f_cluster = alloc_chain(blob)
            raw_dir.extend(encode_lfn_and_short(fname, idx, False, f_cluster, len(blob)))
            idx += 1
        return alloc_chain(bytes(raw_dir))

    root_cluster = write_dir(root_node)
    total_sectors = reserved_sectors + num_fats * fat_sectors + total_clusters * sectors_per_cluster
    img = bytearray(total_sectors * bytes_per_sector)

    # Boot sector BPB
    img[0:3] = b"\xeb\x58\x90"
    img[3:11] = b"OPDFAT32"
    struct.pack_into("<H", img, 11, bytes_per_sector)
    img[13] = sectors_per_cluster
    struct.pack_into("<H", img, 14, reserved_sectors)
    img[16] = num_fats
    struct.pack_into("<I", img, 32, total_sectors)
    struct.pack_into("<I", img, 36, fat_sectors)
    struct.pack_into("<I", img, 44, root_cluster)
    img[82:90] = b"FAT32   "
    img[510:512] = b"\x55\xaa"

    fat_bytes = struct.pack(f"<{len(fat)}I", *fat)
    for fi in range(num_fats):
        foff = (reserved_sectors + fi * fat_sectors) * bytes_per_sector
        img[foff:foff + len(fat_bytes)] = fat_bytes

    data_off = (reserved_sectors + num_fats * fat_sectors) * bytes_per_sector
    for c, buf in cluster_data.items():
        off = data_off + (c - 2) * cluster_size
        img[off:off + cluster_size] = buf
    return bytes(img)


def make_android_boot_v0(kernel: bytes, ramdisk: bytes, page_size: int = 4096) -> bytes:
    hdr = bytearray(page_size)
    hdr[0:8] = b"ANDROID!"
    struct.pack_into("<9I", hdr, 8, len(kernel), 0, len(ramdisk), 0, 0, 0, 0, page_size, 0)
    k_pad = extract_esp.align_up(len(kernel), page_size)
    r_pad = extract_esp.align_up(len(ramdisk), page_size)
    out = bytearray(hdr)
    out.extend(kernel)
    out.extend(b"\x00" * (k_pad - len(kernel)))
    out.extend(ramdisk)
    out.extend(b"\x00" * (r_pad - len(ramdisk)))
    return bytes(out)


def make_vroot01_header(img_bytes: bytes) -> bytes:
    blocks = len(img_bytes) // 4096
    img_sha = hashlib.sha256(img_bytes).digest()
    tbl = bytearray(blocks * 32)
    for i in range(blocks):
        tbl[i * 32:(i + 1) * 32] = hashlib.sha256(img_bytes[i * 4096:(i + 1) * 4096]).digest()
    tbl_sha = hashlib.sha256(bytes(tbl)).digest()
    hdr = bytearray(160)
    hdr[0:8] = b"VROOT01\x00"
    struct.pack_into("<IIIIQQ", hdr, 8, 1, 160, 4096, 0, len(img_bytes), blocks)
    hdr[56:88] = img_sha
    hdr[88:120] = tbl_sha
    return bytes(hdr)


SYNTHETIC_IPADOS_VOL_UUID = "A1B2C3D4-E5F6-4789-ABCD-EF0123456789"


def make_synthetic_dbr_seed(logical_gib: int = 2, vol_uuid: str | None = None) -> tuple[bytes, str, str]:
    c_uuid = uuid.UUID("11223344-5566-7788-99AA-BBCCDDEEFF00")
    v_uuid = uuid.UUID(vol_uuid or SYNTHETIC_IPADOS_VOL_UUID)
    p0 = bytearray(4096)
    p0[32:36] = b"NXSB"
    struct.pack_into("<I", p0, 36, 4096)
    struct.pack_into("<Q", p0, 40, (logical_gib * GIB) // 4096)
    p0[72:88] = c_uuid.bytes
    p1 = bytearray(4096)
    p1[32:36] = b"APSB"
    p1[240:256] = v_uuid.bytes
    extent_data = bytes(p0) + bytes(p1)
    blob = (
        struct.pack("<8sIIQQ", b"DBRDISK1", 1, 4096, logical_gib * GIB, 1)
        + struct.pack("<QQ", 0, len(extent_data))
        + extent_data
    )
    return blob, str(c_uuid).upper(), str(v_uuid).upper()


class TestExtractVendorFw(unittest.TestCase):
    def test_opdsnsr1_archive_format_and_synthetic_soc0_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "vendor/etc/sensors/config").mkdir(parents=True)
            (root / "vendor/etc/sensors/sns_reg_config").write_bytes(b"reg_cfg_v1\n")
            (root / "vendor/etc/sensors/config/a.json").write_bytes(b'{"sensor":"a"}\n')
            (root / "odm/etc/sensor/config").mkdir(parents=True)
            (root / "odm/etc/sensor/odm_info.txt").write_bytes(b"opd2515\n")
            (root / "odm/etc/sensor/config/json_list").write_bytes(b"icm456xx.json\n")
            (root / "mnt/vendor/persist/sensors/registry/registry").mkdir(parents=True)
            (root / "mnt/vendor/persist/sensors/registry/sns_reg_version").write_bytes(b"1\n")
            (root / "mnt/vendor/persist/sensors/registry/parsed_file_list.csv").write_bytes(b"a,1\n")
            (root / "mnt/vendor/persist/sensors/registry/registry/icm456xx.reg").write_bytes(b"CAL=OK\n")

            blob, meta = extract_fw.pack_sensors_registry(root)
            self.assertEqual(meta["magic"], "OPDSNSR1")
            self.assertEqual(meta["total_bytes"], len(blob))
            # 6 synthetic soc0 + 2 vendor + 2 odm + 2 regroot + 1 registry = 13 entries
            self.assertEqual(meta["entry_count"], 13)
            # Verify soc_id=727 fallback payload is intact inside archive
            self.assertIn(b"socinfo/soc_id", blob)
            self.assertIn(b"727\n", blob)

    def test_mocked_adb_build_mode_extracts_all_blobs_and_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "fw_out"
            vendor_tar = make_tar_bytes({
                "sensors/sns_reg_config": b"cfg\n",
                "sensors/config/base.json": b"{}\n",
            })
            odm_tar = make_tar_bytes({
                "sensor/config/json_list": b"icm.json\n",
                "sensor/board.txt": b"opd2515\n",
            })
            persist_tar = make_tar_bytes({
                "registry/sns_reg_version": b"2\n",
                "registry/parsed_file_list.csv": b"f,1\n",
                "registry/registry/icm456xx": b"cal_data\n",
            })
            remote_blobs = {
                "/vendor/firmware/vpu40_1v.mbn": b"ELF_VPU40_TEST" * 16,
                "/vendor/firmware/gen80900_gmu.bin": b"GMU_TEST" * 8,
                "/vendor/firmware/gen80900_sqe.fw": b"SQE_TEST" * 8,
                "/vendor/firmware/gen80900_zap.mbn": b"ZAP_TEST" * 8,
                "/odm/etc/wifi/wcn7750/bdwlan.elf": b"BDF_TEST" * 8,
                "/odm/etc/wifi/wcn7750/regdb.bin": b"REGDB_TEST" * 8,
                "/vendor/bt_firmware/image/ornbtfw10.mbn": b"BT_MBN_TEST" * 8,
            }

            def fake_run(cmd, **kwargs):
                is_bytes = not kwargs.get("text", False)
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    return cp(("OPD2515" if cmd[-1] == "ro.product.model" else "OP6548L1") + "\n")
                s = cmd[-1]
                if "su -c id" in s:
                    return cp("uid=0(root)\n")
                if "for p in" in s:
                    for path in remote_blobs:
                        if path in s:
                            return cp(path + "\n")
                    return cp("")
                if is_bytes:
                    if "/sys/devices/soc0/soc_id" in s:
                        return subprocess.CompletedProcess(cmd, 0, b"727\n", b"")
                    if "/sys/devices/soc0/" in s:
                        return subprocess.CompletedProcess(cmd, 0, b"", b"")
                    if "-C /vendor/etc sensors" in s:
                        return subprocess.CompletedProcess(cmd, 0, vendor_tar, b"")
                    if "-C /odm/etc sensor" in s:
                        return subprocess.CompletedProcess(cmd, 0, odm_tar, b"")
                    if "-C /mnt/vendor/persist/sensors registry" in s:
                        return subprocess.CompletedProcess(cmd, 0, persist_tar, b"")
                    for path, data in remote_blobs.items():
                        if path in s:
                            return subprocess.CompletedProcess(cmd, 0, data, b"")
                    return subprocess.CompletedProcess(cmd, 1, b"", b"not found")
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_run):
                code, rep = extract_fw.run_extract(out_dir=out_dir, mode="build", serial="SER_FW")

            self.assertEqual(code, extract_fw.EXIT_OK, rep)
            self.assertTrue(rep["ok"])
            self.assertTrue((out_dir / "SHA256SUMS.txt").is_file())
            self.assertTrue((out_dir / "manifest.json").is_file())
            self.assertTrue((out_dir / "sensors-registry" / "sensors_registry.bin").is_file())
            self.assertIn("gpu-firmware/gen80900_gmu.bin", rep["files"])
            self.assertIn("wifi-bdf/bdwlan.elf", rep["files"])
            self.assertIn("video-firmware/vpu40_1v.mbn", rep["files"])
            self.assertIn("bt-firmware/ornbtfw10.mbn", rep["files"])

    def test_rejects_non_opd2515_and_unsafe_tar_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            def fake_bad_dev(cmd, **kwargs):
                if "get-state" in cmd:
                    return cp("device\n")
                if "getprop" in cmd:
                    return cp(("OPD2516" if cmd[-1] == "ro.product.model" else "OP6548L2") + "\n")
                return cp("")

            with mock.patch.object(subprocess, "run", side_effect=fake_bad_dev):
                code, _ = extract_fw.run_extract(out_dir=Path(td) / "out", mode="runtime")
            self.assertEqual(code, extract_fw.EXIT_SAFETY)

            evil_tar = make_tar_bytes({"../../evil.txt": b"pwn"})
            with self.assertRaises(PermissionError):
                extract_fw.safe_extract_tar_bytes(evil_tar, Path(td) / "safe_dst")

    def test_dry_run_json_zero_adb_calls(self):
        with tempfile.TemporaryDirectory() as td:
            buf = io.StringIO()
            with mock.patch.object(subprocess, "run") as m_run, redirect_stdout(buf):
                rc = extract_fw.main(["--out", str(Path(td) / "out"), "--mode", "build", "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            m_run.assert_not_called()
            self.assertTrue(json.loads(buf.getvalue())["dry_run"])


class TestExtractIpswIpados27(unittest.TestCase):
    def test_inspect_ipsw_validates_build_detects_aea_and_extracts(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ipsw_p = base / "test_24A446.ipsw"
            manifest = {
                "ProductVersion": "27.0.1",
                "ProductBuildVersion": "24A446",
                "SupportedProductTypes": ["iPad16,1"],
                "BuildIdentities": [{
                    "Manifest": {
                        "KernelCache": {"Info": {"Path": "kernelcache.release.ipad16"}},
                        "DeviceTree": {"Info": {"Path": "Firmware/all_flash/DeviceTree.j410ap.im4p"}},
                        "StaticTrustCache": {"Info": {"Path": "Firmware/043-68950-668.dmg.trustcache"}},
                        "OS": {"Info": {"Path": "043-68950-668.dmg.aea"}},
                        "Cryptex1,SystemOS": {"Info": {"Path": "043-69086-713.dmg.aea"}},
                    }
                }],
            }
            with zipfile.ZipFile(ipsw_p, "w") as zf:
                zf.writestr("BuildManifest.plist", plistlib.dumps(manifest))
                zf.writestr("kernelcache.release.ipad16", b"IM4P_KERNEL")
                zf.writestr("Firmware/all_flash/DeviceTree.j410ap.im4p", b"IM4P_DT")
                zf.writestr("Firmware/043-68950-668.dmg.trustcache", b"TC_BLOB")
                zf.writestr("043-68950-668.dmg.aea", b"AEA1_OS_ENC")
                zf.writestr("043-69086-713.dmg.aea", b"AEA1_SYSOS_ENC")

            # Build mismatch hard refusal
            c_bad, _ = extract_ipsw.inspect_ipsw(ipsw_p, expected_build="99Z999")
            self.assertEqual(c_bad, extract_ipsw.EXIT_SAFETY)

            # Matching build + extract
            out_dir = base / "extracted"
            c_ok, rep = extract_ipsw.inspect_ipsw(ipsw_p, expected_build="24A446", out_dir=out_dir, extract=True)
            self.assertEqual(c_ok, extract_ipsw.EXIT_OK, rep)
            self.assertEqual(len(rep["needs_aea_decryption"]), 2)
            self.assertTrue((out_dir / "SHA256SUMS.txt").is_file())
            self.assertTrue((out_dir / "kernelcache.release.ipad16").is_file())

    def test_build_shngroot_v2_header_vroot_and_sha_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            dec_dir = base / "decrypted"
            vr_dir = base / "vroot"
            dec_dir.mkdir()
            (vr_dir / "OS").mkdir(parents=True)
            (vr_dir / "SystemOS").mkdir(parents=True)

            os_img = b"\x11" * (4 * 4096)
            sysos_img = b"\x22" * (3 * 4096)
            (dec_dir / "043-68950-668.dmg").write_bytes(os_img)
            (dec_dir / "043-69086-713.dmg").write_bytes(sysos_img)
            (vr_dir / "OS" / "manifest.header.bin").write_bytes(make_vroot01_header(os_img))
            (vr_dir / "SystemOS" / "manifest.header.bin").write_bytes(make_vroot01_header(sysos_img))

            # Refuse /dev/ output target
            c_dev, _ = extract_ipsw.build_shngroot(dec_dir, vr_dir, Path("/dev/sda"))
            self.assertEqual(c_dev, extract_ipsw.EXIT_SAFETY)

            out_img = base / "shngroot-24A446.img"
            c_dry, r_dry = extract_ipsw.build_shngroot(dec_dir, vr_dir, out_img, dry_run=True)
            self.assertEqual(c_dry, extract_ipsw.EXIT_OK, r_dry)
            self.assertFalse(out_img.exists())

            c_ok, rep = extract_ipsw.build_shngroot(dec_dir, vr_dir, out_img)
            self.assertEqual(c_ok, extract_ipsw.EXIT_OK, rep)
            raw = out_img.read_bytes()
            self.assertEqual(raw[0:8], b"SHNGROOT")
            ver, nrows, total_b = struct.unpack_from("<IIQ", raw, 8)
            self.assertEqual((ver, nrows, total_b), (2, 4, len(raw)))
            self.assertEqual(raw[4064:4096], hashlib.sha256(raw[:4064]).digest())
            self.assertEqual(hashlib.sha256(raw[:4096]).hexdigest(), rep["manifest_sha256"])

            # Corrupt 1 byte in OS image -> must fail EXIT_INTEGRITY (4)
            bad_os = bytearray(os_img)
            bad_os[100] ^= 0x01
            (dec_dir / "043-68950-668.dmg").write_bytes(bytes(bad_os))
            c_bad, _ = extract_ipsw.build_shngroot(dec_dir, vr_dir, base / "bad.img")
            self.assertEqual(c_bad, extract_ipsw.EXIT_INTEGRITY)
            self.assertFalse((base / "bad.img.part").exists())

    def _make_synthetic_j820ap_ipsw(
        self,
        ipsw_path: Path,
        os_raw: bytes,
        sysos_raw: bytes,
        build: str = "24A446",
        products: list[str] | None = None,
        device_class: str = "j820ap",
        use_aea: bool = True,
    ) -> list[dict]:
        os_member = "043-68950-668.dmg.aea" if use_aea else "043-68950-668.dmg"
        sys_member = "043-69086-713.dmg.aea" if use_aea else "043-69086-713.dmg"
        manifest = {
            "ProductVersion": "27.0.1",
            "ProductBuildVersion": build,
            "SupportedProductTypes": products if products is not None else ["iPad17,1", "iPad17,3"],
            "BuildIdentities": [
                {
                    "ApChipID": "0x8142",
                    "ApBoardID": "0x0C",
                    "Info": {"DeviceClass": device_class, "RestoreBehavior": "Erase"},
                    "Manifest": {
                        "OS": {"Info": {"Path": os_member}},
                        "Cryptex1,SystemOS": {"Info": {"Path": sys_member}},
                        "KernelCache": {"Info": {"Path": "kernelcache.release.ipad17"}},
                    },
                }
            ],
        }
        with zipfile.ZipFile(ipsw_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("BuildManifest.plist", plistlib.dumps(manifest))
            zf.writestr("kernelcache.release.ipad17", b"UNNEEDED_KERNELCACHE_MEMBER" * 64)
            zf.writestr(os_member, (b"AEA1_WRAP:" + os_raw) if use_aea else os_raw)
            zf.writestr(sys_member, (b"AEA1_WRAP:" + sysos_raw) if use_aea else sysos_raw)

        def _pin(name: str, comp: str, vuuid: str, raw_b: bytes) -> dict:
            blks = len(raw_b) // 4096
            tbl = b"".join(hashlib.sha256(raw_b[i * 4096:(i + 1) * 4096]).digest() for i in range(blks))
            return {
                "name": name,
                "component": comp,
                "volume_uuid": vuuid,
                "image_bytes": len(raw_b),
                "blocks": blks,
                "image_sha256": hashlib.sha256(raw_b).hexdigest(),
                "table_sha256": hashlib.sha256(tbl).hexdigest(),
            }

        return [
            _pin("OS", "OS", "2F8E6EED-68D5-4261-B8A3-12571BAA2DD4", os_raw),
            _pin("SystemOS", "Cryptex1,SystemOS", "F914C62A-AD00-47C6-8281-5746291C339A", sysos_raw),
        ]

    def test_auto_shngroot_dry_run_and_windows_device_path_refusals(self):
        # 1. Default 24A446 dry-run matches exact 14.672 GiB (15,753,805,824 B) & pinned manifest SHA-256
        buf = io.StringIO()
        with mock.patch.object(subprocess, "run") as m_run, redirect_stdout(buf):
            rc = extract_ipsw.main(["--mode", "auto-shngroot", "--dry-run", "--json"])
        self.assertEqual(rc, extract_ipsw.EXIT_OK)
        m_run.assert_not_called()
        rep = json.loads(buf.getvalue())
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["planned_total_bytes"], 15753805824)
        self.assertEqual(
            rep["planned_manifest_sha256"],
            "ebf57107c50274b8e05ce0c39a15901329e54e76d9ea351a4d637c3bd1639b07",
        )
        self.assertEqual(rep["ipsw"], extract_ipsw.DEFAULT_24A446_IPSW_URL)

        # 2. Hard-refuse Unix /dev/* AND Windows \\.\PhysicalDrive* / \\?\* / reserved DOS names
        for bad_out in (
            "/dev/disk4",
            r"\\.\PhysicalDrive0",
            r"\\.\HarddiskVolume2",
            r"\\?\Volume{1234}",
            "//./PhysicalDrive1",
            "NUL",
            "CON.img",
        ):
            code, bad_rep = extract_ipsw.auto_build_shngroot(out_img=Path(bad_out), dry_run=True)
            self.assertEqual(code, extract_ipsw.EXIT_SAFETY, f"Did not block unsafe target {bad_out!r}: {bad_rep}")

    def test_auto_shngroot_http_range_stream_ipsw_decrypt_delete_aea_and_vroot_bundle(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            os_raw = bytes(((i * 73 + 19) & 0xFF) for i in range(4 * 4096))
            sysos_raw = bytes(((i * 41 + 3) & 0xFF) for i in range(3 * 4096))
            remote_zip_path = base / "remote_24A446.ipsw"
            pins = self._make_synthetic_j820ap_ipsw(remote_zip_path, os_raw, sysos_raw, use_aea=True)
            remote_bytes = remote_zip_path.read_bytes()

            # Build VROOT01 headers + VROOTB01 bundle (`kernel-stable.macho.vroot`) for cross-check
            os_hdr = make_vroot01_header(os_raw) + b"\xaa" * (544 - 160)
            sys_hdr = make_vroot01_header(sysos_raw) + b"\xbb" * (544 - 160)
            os_hdr_p = base / "os.header.bin"
            sys_hdr_p = base / "sys.header.bin"
            os_hdr_p.write_bytes(os_hdr)
            sys_hdr_p.write_bytes(sys_hdr)

            cursor = 32 + 16 * 2
            vroot_bundle_bytes = (
                struct.pack("<8sQQQ", b"VROOTB01", 1, 2, cursor + len(os_hdr) + len(sys_hdr))
                + struct.pack("<QQ", cursor, len(os_hdr))
                + struct.pack("<QQ", cursor + len(os_hdr), len(sys_hdr))
                + os_hdr
                + sys_hdr
            )
            bundle_p = base / "kernel-stable.macho.vroot"
            bundle_p.write_bytes(vroot_bundle_bytes)

            range_requests: list[tuple[str, str | None]] = []

            class FakeHttpResp:
                def __init__(self, status: int, body: bytes, headers: dict[str, str]):
                    self.status = status
                    self._buf = io.BytesIO(body)
                    self.headers = headers

                def read(self, n: int = -1) -> bytes:
                    return self._buf.read(n)

                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    return False

            def fake_urlopen(req, timeout=120):
                method = req.get_method()
                rng = req.get_header("Range")
                range_requests.append((method, rng))
                if method == "HEAD":
                    return FakeHttpResp(200, b"", {"Content-Length": str(len(remote_bytes))})
                assert rng and rng.startswith("bytes="), f"Non-Range GET attempted: {rng}"
                s_str, e_str = rng[len("bytes="):].split("-", 1)
                s_i, e_i = int(s_str), int(e_str)
                slice_b = remote_bytes[s_i:e_i + 1]
                return FakeHttpResp(206, slice_b, {"Content-Length": str(len(slice_b))})

            ipsw_calls: list[list[str]] = []

            def fake_ipsw_run(cmd, **kwargs):
                ipsw_calls.append([str(c) for c in cmd])
                if "--key" in cmd:
                    return cp("base64:dGVzdGtleTI0QTQ0Ng==\n")
                out_idx = cmd.index("--output") + 1
                tmp_out = Path(cmd[out_idx])
                aea_in = Path(cmd[-1])
                wrapped = aea_in.read_bytes()
                assert wrapped.startswith(b"AEA1_WRAP:")
                plain_name = aea_in.with_suffix("").name
                (tmp_out / plain_name).write_bytes(wrapped[len(b"AEA1_WRAP:"):])
                return cp("decrypted\n")

            fake_url = "https://updates.cdn-apple.com/mock/24A446_Restore.ipsw"
            cache_dir = base / "cache"
            out_img = base / "shngroot-test.img"

            # A. --check-only over mocked HTTP Range verifies BuildManifest without running `ipsw fw aea`
            with (
                mock.patch.object(urllib.request, "urlopen", side_effect=fake_urlopen),
                mock.patch.object(shutil, "which", return_value="/usr/local/bin/ipsw"),
                mock.patch.object(subprocess, "run", side_effect=fake_ipsw_run),
            ):
                c_chk, r_chk = extract_ipsw.auto_build_shngroot(
                    ipsw_spec=fake_url,
                    out_img=out_img,
                    cache_dir=cache_dir,
                    aea_backend="ipsw",
                    check_only=True,
                    os_vroot_header=os_hdr_p,
                    systemos_vroot_header=sys_hdr_p,
                    vroot_bundle=bundle_p,
                    quiet=True,
                    _pinned_windows=pins,
                    _expected_manifest_sha256=None,
                )
            self.assertEqual(c_chk, extract_ipsw.EXIT_OK, r_chk)
            self.assertFalse(out_img.exists())
            self.assertEqual(len(ipsw_calls), 0)
            self.assertTrue(any(m == "HEAD" for m, _ in range_requests))

            # B. Full HTTP Range stream + mocked cross-platform `ipsw fw aea` + `--delete-aea`
            with (
                mock.patch.object(urllib.request, "urlopen", side_effect=fake_urlopen),
                mock.patch.object(shutil, "which", return_value="/usr/local/bin/ipsw"),
                mock.patch.object(subprocess, "run", side_effect=fake_ipsw_run),
            ):
                c_ok, r_ok = extract_ipsw.auto_build_shngroot(
                    ipsw_spec=fake_url,
                    out_img=out_img,
                    cache_dir=cache_dir,
                    jobs=4,
                    aea_backend="ipsw",
                    delete_aea=True,
                    os_vroot_header=os_hdr_p,
                    systemos_vroot_header=sys_hdr_p,
                    vroot_bundle=bundle_p,
                    quiet=True,
                    _pinned_windows=pins,
                    _expected_manifest_sha256=None,
                )
            self.assertEqual(c_ok, extract_ipsw.EXIT_OK, r_ok)
            self.assertTrue(out_img.is_file())
            self.assertTrue(out_img.with_suffix(".json").is_file())
            # --delete-aea removed both .dmg.aea archives while keeping decrypted .dmg + .dmg.json
            self.assertEqual(list(cache_dir.glob("*.aea")), [])
            self.assertTrue((cache_dir / "043-68950-668.dmg").is_file())
            self.assertTrue((cache_dir / "043-68950-668.dmg.json").is_file())
            self.assertEqual(len(ipsw_calls), 4)  # 2x --key + 2x --key-val decrypt

            # Verify SHNGROOT v2 binary header & byte-identical equivalence with build_shngroot()
            vr_dir = base / "vr_ref"
            (vr_dir / "OS").mkdir(parents=True)
            (vr_dir / "SystemOS").mkdir(parents=True)
            (vr_dir / "OS" / "manifest.header.bin").write_bytes(os_hdr[:160])
            (vr_dir / "SystemOS" / "manifest.header.bin").write_bytes(sys_hdr[:160])
            ref_img = base / "ref.img"
            c_ref, r_ref = extract_ipsw.build_shngroot(cache_dir, vr_dir, ref_img)
            self.assertEqual(c_ref, extract_ipsw.EXIT_OK, r_ref)
            self.assertEqual(r_ok["manifest_sha256"], r_ref["manifest_sha256"])
            self.assertEqual(out_img.read_bytes(), ref_img.read_bytes())

            # C. Re-run hits decrypted cache with ZERO additional `ipsw` subprocess calls
            ipsw_calls.clear()
            out_img2 = base / "shngroot-cached.img"
            with (
                mock.patch.object(urllib.request, "urlopen", side_effect=fake_urlopen),
                mock.patch.object(shutil, "which", return_value="/usr/local/bin/ipsw"),
                mock.patch.object(subprocess, "run", side_effect=fake_ipsw_run),
            ):
                c_ok2, _ = extract_ipsw.auto_build_shngroot(
                    ipsw_spec=str(remote_zip_path),
                    out_img=out_img2,
                    cache_dir=cache_dir,
                    aea_backend="ipsw",
                    quiet=True,
                    _pinned_windows=pins,
                    _expected_manifest_sha256=r_ref["manifest_sha256"],
                )
            self.assertEqual(c_ok2, extract_ipsw.EXIT_OK)
            self.assertEqual(len(ipsw_calls), 0)

            # D. Mismatched VROOTB01 bundle fails fast with EXIT_INTEGRITY (4)
            bad_bundle = bytearray(vroot_bundle_bytes)
            bad_bundle[64 + 60] ^= 0xFF
            bad_bundle_p = base / "bad.vroot"
            bad_bundle_p.write_bytes(bytes(bad_bundle))
            c_bad_vr, _ = extract_ipsw.auto_build_shngroot(
                ipsw_spec=str(remote_zip_path),
                out_img=base / "never.img",
                cache_dir=cache_dir,
                vroot_bundle=bad_bundle_p,
                dry_run=True,
                quiet=True,
                _pinned_windows=pins,
                _expected_manifest_sha256=None,
            )
            self.assertEqual(c_bad_vr, extract_ipsw.EXIT_INTEGRITY)

            # E. Wrong BuildManifest build/device_class fails with EXIT_SAFETY (3)
            wrong_ipsw = base / "wrong_build.ipsw"
            self._make_synthetic_j820ap_ipsw(wrong_ipsw, os_raw, sysos_raw, build="24A999", use_aea=False)
            c_wrong, _ = extract_ipsw.auto_build_shngroot(
                ipsw_spec=str(wrong_ipsw),
                out_img=base / "never2.img",
                cache_dir=base / "cache2",
                check_only=True,
                quiet=True,
                _pinned_windows=pins,
                _expected_manifest_sha256=None,
            )
            self.assertEqual(c_wrong, extract_ipsw.EXIT_SAFETY)


class TestExtractEspKit(unittest.TestCase):
    def _make_boot_img(
        self,
        base: Path,
        bytes_per_sector: int = 512,
        extra_files: dict[str, bytes] | None = None,
    ) -> tuple[Path, dict[str, bytes]]:
        base.mkdir(parents=True, exist_ok=True)
        fat_files = {
            "EFI/UniXNU/Drivers/DarwinBoot.efi": b"MZ_DARWINBOOT_" * 40,
            "EFI/UniXNU/Payloads/kernel.macho": b"FEEDFACF_MACH_" * 120,
            "EFI/UniXNU/Payloads/kernel.macho.adt": b"ADT_BLOB_" * 30,
            "EFI/UniXNU/Payloads/kernel.macho.gpuaddon": b"GPU_ADDON_" * 90,
            "EFI/UniXNU/Payloads/kernel.macho.trustcache": b"TRUSTCACHE_" * 25,
            "EFI/UniXNU/Payloads/kernel.macho.vroot": b"VROOT_BLOB_" * 20,
            "EFI/UniXNU/Payloads/scratch-data.img": b"DBRDISK1_SCR_" * 30,
        }
        if extra_files:
            fat_files.update(extra_files)
        unixnu_efi = b"MZ_UNIXNU_EFI_" * 50
        fat_img = make_synthetic_fat32(fat_files, bytes_per_sector=bytes_per_sector)
        boot_bytes = make_android_boot_v0(unixnu_efi, fat_img, page_size=4096)
        p = base / f"boot_{bytes_per_sector}.img"
        p.write_bytes(boot_bytes)
        return p, {**fat_files, "UniXNU.efi": unixnu_efi}

    def test_extract_full_kit_512b_and_4096b_fat32_compatible_with_setup_p17(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            for bps in (512, 4096):
                boot_p, expected = self._make_boot_img(base, bytes_per_sector=bps)
                out_dir = base / f"full_{bps}"
                code, rep = extract_esp.run_extract_esp_kit(boot_p, out_dir, mode="full-kit")
                self.assertEqual(code, extract_esp.EXIT_OK, rep)
                self.assertEqual((out_dir / "UniXNU.efi").read_bytes(), expected["UniXNU.efi"])
                self.assertEqual((out_dir / "DarwinBoot.efi").read_bytes(), expected["EFI/UniXNU/Drivers/DarwinBoot.efi"])
                self.assertEqual((out_dir / "kernel-stable.macho.gpuaddon").read_bytes(), expected["EFI/UniXNU/Payloads/kernel.macho.gpuaddon"])
                self.assertTrue((out_dir / "SHA256SUMS.txt").is_file())
                # Direct compatibility with setup_dualboot_p17.resolve_payload_kit!
                ok, msg, kit = setup_p17.resolve_payload_kit(out_dir)
                self.assertTrue(ok, msg)
                self.assertIn("kernel-stable.macho.vroot", kit)

    def test_extract_upgrade_5_passes_atomic_upgrade_validator(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            boot_p, _ = self._make_boot_img(base, bytes_per_sector=4096)
            out_dir = base / "upg5"
            code, rep = extract_esp.run_extract_esp_kit(boot_p, out_dir, mode="upgrade-5")
            self.assertEqual(code, extract_esp.EXIT_OK, rep)
            self.assertEqual(len(rep["files"]), 5)
            # Direct compatibility with atomic_upgrade_p17.validate_upgrade_dir!
            v_code, v_msg, meta = upgrade_p17.validate_upgrade_dir(out_dir, slot="stable")
            self.assertEqual(v_code, upgrade_p17.EXIT_OK, v_msg)
            self.assertEqual(len(meta), 5)

    def test_rejects_boot_guard_and_10bit_toml(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            boot_p, _ = self._make_boot_img(base)
            bad_toml = base / "bad.toml"
            bad_toml.write_text(
                TEMPLATE_TOML.read_text(encoding="utf-8").replace('default = "ipados-stable"', 'default = "ipados-stable"\nfallback = "ipados-stable"'),
                encoding="utf-8",
            )
            code, rep = extract_esp.run_extract_esp_kit(boot_p, base / "out", unixnu_toml_override=bad_toml)
            self.assertEqual(code, extract_esp.EXIT_SAFETY, rep)
            self.assertIn("Boot Guard", rep["error"])

    def test_preserve_boot_args_keeps_embedded_args_and_enforces_safety(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            custom_args = "cpus=8 smp=1 fb-bgra=1 tu-cb=0 touchspi=20 backlight=1 bt=1 native-ufs-root=1"
            embedded_toml = (
                'version = 1\n\n[[entry]]\nid = "ipados27"\ntype = "xnu"\n'
                f'path = "Payloads/kernel.macho"\nargs = "{custom_args}"\n'
            ).encode("utf-8")
            boot_p, _ = self._make_boot_img(base, extra_files={"EFI/UniXNU/unixnu.toml": embedded_toml})
            out_dir = base / "preserved"
            code, rep = extract_esp.run_extract_esp_kit(boot_p, out_dir, mode="full-kit", preserve_boot_args=True)
            self.assertEqual(code, extract_esp.EXIT_OK, rep)
            self.assertTrue(rep.get("preserved_boot_args"))
            rendered = (out_dir / "unixnu.toml").read_text(encoding="utf-8")
            self.assertEqual(rendered.count(f'args = "{custom_args}"'), 2)

            bad_embedded = (
                'version = 1\n\n[[entry]]\nid = "ipados27"\ntype = "xnu"\n'
                'path = "Payloads/kernel.macho"\nargs = "cpus=8 fb-bgra=1 tu-cb=0 fb-10bit=1"\n'
            ).encode("utf-8")
            boot_bad, _ = self._make_boot_img(base / "bad", extra_files={"EFI/UniXNU/unixnu.toml": bad_embedded})
            c_bad, r_bad = extract_esp.run_extract_esp_kit(boot_bad, base / "bad_out", preserve_boot_args=True)
            self.assertEqual(c_bad, extract_esp.EXIT_SAFETY, r_bad)
            self.assertIn("fb-10bit=1", r_bad["error"])

            # Conflict guard: --preserve-boot-args + --unixnu-toml -> EXIT_USAGE
            c_conf, r_conf = extract_esp.run_extract_esp_kit(
                boot_p, base / "conf_out", unixnu_toml_override=TEMPLATE_TOML, preserve_boot_args=True
            )
            self.assertEqual(c_conf, extract_esp.EXIT_USAGE, r_conf)
            self.assertIn("Cannot combine", r_conf["error"])

            # Newline guard in preserved args -> EXIT_SAFETY
            nl_toml = (
                'version = 1\n\n[[entry]]\nid = "ipados27"\ntype = "xnu"\n'
                'path = "Payloads/kernel.macho"\nargs = """cpus=8\nfb-bgra=1"""\n'
            ).encode("utf-8")
            boot_nl, _ = self._make_boot_img(base / "nl", extra_files={"EFI/UniXNU/unixnu.toml": nl_toml})
            c_nl, r_nl = extract_esp.run_extract_esp_kit(boot_nl, base / "nl_out", preserve_boot_args=True)
            self.assertIn(c_nl, (extract_esp.EXIT_SAFETY, extract_esp.EXIT_USAGE), r_nl)

    def test_extract_upgrade_5_include_vroot_compatible_with_atomic_upgrade(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            boot_p, expected = self._make_boot_img(base, bytes_per_sector=4096)
            out_dir = base / "upg6"
            code, rep = extract_esp.run_extract_esp_kit(boot_p, out_dir, mode="upgrade-5", include_vroot=True)
            self.assertEqual(code, extract_esp.EXIT_OK, rep)
            self.assertEqual(len(rep["files"]), 6)
            self.assertEqual(
                (out_dir / "kernel-stable.macho.vroot").read_bytes(),
                expected["EFI/UniXNU/Payloads/kernel.macho.vroot"],
            )
            v_code, v_msg, meta = upgrade_p17.validate_upgrade_dir(out_dir, slot="stable")
            self.assertEqual(v_code, upgrade_p17.EXIT_OK, v_msg)
            self.assertEqual(len(meta), 6)
            self.assertIn("kernel-stable.macho.vroot", meta)


class TestGrowDataSeed(unittest.TestCase):
    def test_inspect_and_min_unixnu_formula_parity(self):
        for g in (64, 96, 128, 306):
            self.assertEqual(grow_seed.min_unixnu_bytes(g * GIB), preflight.min_unixnu_bytes(g))

        with tempfile.TemporaryDirectory() as td:
            blob, c_uuid, v_uuid = make_synthetic_dbr_seed(logical_gib=2)
            seed_p = Path(td) / "data-ram2g.dbr"
            seed_p.write_bytes(blob)
            code, rep = grow_seed.inspect_seed(seed_p)
            self.assertEqual(code, grow_seed.EXIT_OK, rep)
            self.assertEqual(rep["logical_gib"], 2)
            self.assertEqual(rep["container_uuid"], c_uuid)
            self.assertEqual(rep["volume_uuids"], [v_uuid])

    def test_grow_dry_run_128g_and_306g_and_safety_refusals(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            blob, _, _ = make_synthetic_dbr_seed(logical_gib=2)
            seed_p = base / "data-ram2g.dbr"
            seed_p.write_bytes(blob)

            c128, r128 = grow_seed.grow_seed(seed_p, base / "data-128g.dbr", gib=128, dry_run=True)
            self.assertEqual(c128, grow_seed.EXIT_OK, r128)
            self.assertEqual(r128["recommended_p16_gib"], 150)

            c306, r306 = grow_seed.grow_seed(seed_p, base / "data-306g.dbr", gib=306, dry_run=True)
            self.assertEqual(c306, grow_seed.EXIT_OK, r306)
            self.assertEqual(r306["recommended_p16_gib"], 328)

            # Refuse shrinking (306 GiB -> 128 GiB)
            blob306, _, _ = make_synthetic_dbr_seed(logical_gib=306)
            seed306 = base / "data-306g-in.dbr"
            seed306.write_bytes(blob306)
            c_shr, _ = grow_seed.grow_seed(seed306, base / "out.dbr", gib=128, dry_run=True)
            self.assertEqual(c_shr, grow_seed.EXIT_SAFETY)

            # Refuse overwriting existing output
            existing = base / "exists.dbr"
            existing.write_bytes(b"existing")
            c_ov, _ = grow_seed.grow_seed(seed_p, existing, gib=128, dry_run=True)
            self.assertEqual(c_ov, grow_seed.EXIT_SAFETY)

            # Refuse /dev/ output
            c_dev, _ = grow_seed.grow_seed(seed_p, Path("/dev/disk9"), gib=128, dry_run=True)
            self.assertEqual(c_dev, grow_seed.EXIT_SAFETY)

    def test_dbr_pack_roundtrip_and_shngseed2(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            raw_p = base / "tiny.raw"
            p0 = bytearray(4096)
            p0[32:36] = b"NXSB"
            p0[72:88] = uuid.UUID("11223344-5566-7788-99AA-BBCCDDEEFF00").bytes
            p2 = bytearray(4096)
            p2[32:36] = b"APSB"
            p2[240:256] = uuid.UUID(SYNTHETIC_IPADOS_VOL_UUID).bytes
            raw_p.write_bytes(bytes(p0) + bytes(4096) + bytes(p2) + bytes(4096))

            out_p = base / "packed.dbr"
            meta = grow_seed.dbr_pack(raw_p, out_p)
            self.assertEqual(meta["bytes"], 16384)
            self.assertEqual(meta["volume_uuids"], [SYNTHETIC_IPADOS_VOL_UUID])
            logical, extents = grow_seed.dbr_regions(out_p.read_bytes())
            self.assertEqual(logical, 16384)
            self.assertEqual(len(extents), 2)
            self.assertEqual(len(grow_seed.seed_identity(logical, extents)), 64)

    def _run_mocked_live_grow(
        self,
        base: Path,
        base_vol_uuid: str,
        grown_vol_uuids: list[str],
        expected_uuid: str = "",
        target_gib: int = 4,
    ) -> tuple[int, dict, Path]:
        blob, c_uuid, _ = make_synthetic_dbr_seed(logical_gib=2, vol_uuid=base_vol_uuid)
        seed_p = base / "data-ram2g.dbr"
        seed_p.write_bytes(blob)
        out_p = base / f"data-{target_gib}g.dbr"

        attached_plist = plistlib.dumps({
            "system-entities": [
                {"dev-entry": "/dev/disk99", "content-hint": "GUID_partition_scheme"},
                {"dev-entry": "/dev/disk100", "content-hint": "EF57347C-0000-11AA-AA11-00306543ECAC"},
            ]
        }).decode("utf-8")

        def fake_run_tool(*args):
            if args[0] == "hdiutil":
                raw_path = Path(args[-1])
                # Simulate APFS resizeContainer updating NXSB block count in header
                with raw_path.open("r+b") as fh:
                    hdr = bytearray(fh.read(4096))
                    struct.pack_into("<Q", hdr, 40, (target_gib * GIB) // 4096)
                    fh.seek(0)
                    fh.write(hdr)
                return attached_plist
            return ""

        def fake_dbr_pack(raw_path: Path, dst: Path) -> dict:
            dst.write_bytes(b"PACKED_GROWN_DBR")
            return {
                "bytes": target_gib * GIB,
                "sha256": "c" * 64,
                "encoded_bytes": 16,
                "encoded_sha256": sha256_b(b"PACKED_GROWN_DBR"),
                "container_uuid": c_uuid,
                "volume_uuids": grown_vol_uuids,
                "packed": True,
            }

        with (
            mock.patch.object(grow_seed.platform, "system", return_value="Darwin"),
            mock.patch.object(grow_seed, "_run_tool", side_effect=fake_run_tool),
            mock.patch.object(grow_seed, "_wait_for_container", return_value="disk100"),
            mock.patch.object(grow_seed.subprocess, "run", return_value=cp("")),
            mock.patch.object(grow_seed, "dbr_pack", side_effect=fake_dbr_pack),
        ):
            code, rep = grow_seed.grow_seed(
                base_path=seed_p,
                output_path=out_p,
                gib=target_gib,
                expected_uuid=expected_uuid,
                dry_run=False,
            )
        return code, rep, out_p

    def test_grow_default_auto_preserves_ipados27_volume_uuid(self):
        with tempfile.TemporaryDirectory() as td:
            ipados_uuid = "A1B2C3D4-E5F6-4789-ABCD-EF0123456789"
            code, rep, out_p = self._run_mocked_live_grow(
                Path(td),
                base_vol_uuid=ipados_uuid,
                grown_vol_uuids=[ipados_uuid],
                expected_uuid="",
            )
            self.assertEqual(code, grow_seed.EXIT_OK, rep)
            self.assertTrue(out_p.is_file())
            self.assertEqual(rep["volume_uuids"], [ipados_uuid])

    def test_grow_auto_preserve_fails_and_unlinks_if_volume_uuid_changes(self):
        with tempfile.TemporaryDirectory() as td:
            code, rep, out_p = self._run_mocked_live_grow(
                Path(td),
                base_vol_uuid="A1B2C3D4-E5F6-4789-ABCD-EF0123456789",
                grown_vol_uuids=["DEADBEEF-0000-4000-8000-000000000001"],
                expected_uuid="",
            )
            self.assertEqual(code, grow_seed.EXIT_INTEGRITY, rep)
            self.assertIn("preservation failed", rep["error"])
            self.assertFalse(out_p.exists())

    def test_grow_explicit_expected_uuid_mismatch_fails_and_unlinks(self):
        with tempfile.TemporaryDirectory() as td:
            ipados_uuid = "A1B2C3D4-E5F6-4789-ABCD-EF0123456789"
            code, rep, out_p = self._run_mocked_live_grow(
                Path(td),
                base_vol_uuid=ipados_uuid,
                grown_vol_uuids=[ipados_uuid],
                expected_uuid="5D3CFD95-EC1B-400C-9CB9-58D9ADC72197",
            )
            self.assertEqual(code, grow_seed.EXIT_INTEGRITY, rep)
            self.assertIn("UUID mismatch", rep["error"])
            self.assertFalse(out_p.exists())


class TestApplyBuild50Patches(unittest.TestCase):
    def _init_git_repo(self, repo_dir: Path, files: dict[str, str]) -> str:
        repo_dir.mkdir(parents=True, exist_ok=True)
        for rel, content in files.items():
            fp = repo_dir / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8")
        env = dict(os.environ)
        env.update({
            "GIT_AUTHOR_NAME": "Test User",
            "GIT_AUTHOR_EMAIL": "test@example.com",
            "GIT_COMMITTER_NAME": "Test User",
            "GIT_COMMITTER_EMAIL": "test@example.com",
        })
        subprocess.run(["git", "-C", str(repo_dir), "init"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(repo_dir), "commit", "-m", "base"],
            check=True,
            capture_output=True,
            env=env,
        )
        return subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True
        ).strip()

    def _make_temp_patchset(self, td: Path):
        ws = td / "ws"
        pdir = td / "patches"
        pdir.mkdir(parents=True, exist_ok=True)

        root_base = self._init_git_repo(ws, {"hello.txt": "line1\nline2\n"})
        sub_dir = ws / "work" / "sub"
        sub_base = self._init_git_repo(sub_dir, {"sub.c": "int x = 1;\n"})

        # Build two real unified patches (root modifies hello.txt + adds new.txt; sub modifies sub.c)
        (ws / "hello.txt").write_text("line1\nline2-patched\n", encoding="utf-8")
        root_diff = subprocess.check_output(["git", "-C", str(ws), "diff", "HEAD"], text=True)
        (ws / "hello.txt").write_text("line1\nline2\n", encoding="utf-8")
        new_file_patch = (
            "diff --git a/added.txt b/added.txt\n"
            "new file mode 100644\n"
            "index 0000000..e69de29\n"
            "--- /dev/null\n"
            "+++ b/added.txt\n"
            "@@ -0,0 +1,1 @@\n"
            "+brand new file\n"
        )
        root_patch_bytes = (root_diff + new_file_patch).encode("utf-8")
        (pdir / "root.patch").write_bytes(root_patch_bytes)

        (sub_dir / "sub.c").write_text("int x = 50;\n", encoding="utf-8")
        sub_patch_bytes = subprocess.check_output(
            ["git", "-C", str(sub_dir), "diff", "HEAD"], text=True
        ).encode("utf-8")
        (sub_dir / "sub.c").write_text("int x = 1;\n", encoding="utf-8")
        (pdir / "sub.patch").write_bytes(sub_patch_bytes)

        manifest = {
            "schema_version": 1,
            "build_id": "b50-test",
            "patches": [
                {
                    "id": "root",
                    "patch": "root.patch",
                    "upstream_url": "https://example.invalid/root.git",
                    "base_commit": root_base,
                    "target_relpath": ".",
                    "bytes": len(root_patch_bytes),
                    "sha256": hashlib.sha256(root_patch_bytes).hexdigest(),
                },
                {
                    "id": "sub",
                    "patch": "sub.patch",
                    "upstream_url": "https://example.invalid/sub.git",
                    "base_commit": sub_base,
                    "target_relpath": "work/sub",
                    "bytes": len(sub_patch_bytes),
                    "sha256": hashlib.sha256(sub_patch_bytes).hexdigest(),
                },
            ],
        }
        mpath = pdir / "manifest.json"
        mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        return ws, mpath, pdir

    def _run_main_json(self, argv: list[str]):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = apply_b50.main(argv)
        return rc, json.loads(buf.getvalue())

    def test_verify_only_real_build73_and_archived_manifests(self):
        # Default manifest is Build #73 (`patches/build73/manifest.json`, 10 pure-text patches)
        rc, res = self._run_main_json(["--verify-only", "--json"])
        self.assertEqual(rc, apply_b50.EXIT_OK, res)
        self.assertTrue(res["ok"])
        self.assertEqual(res["build_id"], "b73")
        self.assertEqual(len(res["patches"]), 10)
        for rec in res["patches"]:
            self.assertTrue(rec["verified"], rec)
            self.assertEqual(rec["actual_sha256"], rec["expected_sha256"])

        # Archived Build #72, #70, #69, #51.7, #51.3, and #50 manifests remain explicitly verifiable via --manifest
        for rel_dir, expected_id, expected_count in (
            ("build72", "b72", 10),
            ("build70", "b70", 10),
            ("build69", "b69", 10),
            ("build51_7", "b51_7-39367ec1", 6),
            ("build51_3", "b51_3-a6f551bb", 6),
            ("build50", "b50-e062734a", 6),
        ):
            arch_manifest = REPO_ROOT / "patches" / rel_dir / "manifest.json"
            rc_a, res_a = self._run_main_json(["--manifest", str(arch_manifest), "--verify-only", "--json"])
            self.assertEqual(rc_a, apply_b50.EXIT_OK, res_a)
            self.assertTrue(res_a["ok"])
            self.assertEqual(res_a["build_id"], expected_id)
            self.assertEqual(len(res_a["patches"]), expected_count)
            for rec in res_a["patches"]:
                self.assertTrue(rec["verified"], rec)
                self.assertEqual(rec["actual_sha256"], rec["expected_sha256"])

    def test_multiple_patches_same_target_relpath_checked_and_applied(self):
        """Two patches sharing one target_relpath (like unixnu + apple-auth-store) check & apply cleanly."""
        with tempfile.TemporaryDirectory() as td:
            ws, mpath, pdir = self._make_temp_patchset(Path(td))
            sub_dir = ws / "work" / "sub"
            doc = json.loads(mpath.read_text(encoding="utf-8"))
            sub_base = doc["patches"][1]["base_commit"]
            extra_patch = (
                "diff --git a/vendored/auth.c b/vendored/auth.c\n"
                "new file mode 100644\n"
                "index 0000000..e69de29\n"
                "--- /dev/null\n"
                "+++ b/vendored/auth.c\n"
                "@@ -0,0 +1,1 @@\n"
                "+int auth_ok = 1;\n"
            ).encode("utf-8")
            (pdir / "sub_extra.patch").write_bytes(extra_patch)
            doc["patches"].append({
                "id": "sub-extra",
                "patch": "sub_extra.patch",
                "upstream_url": "https://example.invalid/sub.git",
                "base_commit": sub_base,
                "target_relpath": "work/sub",
                "bytes": len(extra_patch),
                "sha256": hashlib.sha256(extra_patch).hexdigest(),
            })
            mpath.write_text(json.dumps(doc), encoding="utf-8")

            rc, res = self._run_main_json(
                ["--manifest", str(mpath), "--workspace", str(ws), "--apply", "--json"]
            )
            self.assertEqual(rc, apply_b50.EXIT_OK, res)
            self.assertTrue(res["ok"])
            self.assertEqual(len(res["patches"]), 3)
            self.assertTrue(all(p["applied"] for p in res["patches"]))
            self.assertEqual((sub_dir / "sub.c").read_text(encoding="utf-8"), "int x = 50;\n")
            self.assertEqual((sub_dir / "vendored/auth.c").read_text(encoding="utf-8"), "int auth_ok = 1;\n")

    def test_dry_run_and_apply_on_temp_git_repos(self):
        with tempfile.TemporaryDirectory() as td:
            ws, mpath, _ = self._make_temp_patchset(Path(td))

            rc, res = self._run_main_json(
                ["--manifest", str(mpath), "--workspace", str(ws), "--dry-run", "--json"]
            )
            self.assertEqual(rc, apply_b50.EXIT_OK, res)
            self.assertTrue(res["ok"])
            self.assertEqual((ws / "hello.txt").read_text(encoding="utf-8"), "line1\nline2\n")
            self.assertFalse((ws / "added.txt").exists())

            rc2, res2 = self._run_main_json(
                ["--manifest", str(mpath), "--workspace", str(ws), "--apply", "--json"]
            )
            self.assertEqual(rc2, apply_b50.EXIT_OK, res2)
            self.assertTrue(res2["ok"])
            self.assertTrue(all(p["applied"] for p in res2["patches"]))
            self.assertEqual((ws / "hello.txt").read_text(encoding="utf-8"), "line1\nline2-patched\n")
            self.assertEqual((ws / "added.txt").read_text(encoding="utf-8"), "brand new file\n")
            self.assertEqual((ws / "work/sub/sub.c").read_text(encoding="utf-8"), "int x = 50;\n")

    def test_rejects_commit_mismatch_atomically(self):
        with tempfile.TemporaryDirectory() as td:
            ws, mpath, _ = self._make_temp_patchset(Path(td))
            doc = json.loads(mpath.read_text(encoding="utf-8"))
            doc["patches"][1]["base_commit"] = "0" * 40
            mpath.write_text(json.dumps(doc), encoding="utf-8")

            rc, res = self._run_main_json(
                ["--manifest", str(mpath), "--workspace", str(ws), "--apply", "--json"]
            )
            self.assertEqual(rc, apply_b50.EXIT_SAFETY, res)
            self.assertFalse(res["ok"])
            self.assertTrue(any("Base commit mismatch" in e for e in res["errors"]))
            # Repo 0 must remain completely untouched because check-all-first failed on repo 1!
            self.assertEqual((ws / "hello.txt").read_text(encoding="utf-8"), "line1\nline2\n")
            self.assertFalse((ws / "added.txt").exists())

    def test_rejects_tampered_sha256(self):
        with tempfile.TemporaryDirectory() as td:
            _, mpath, pdir = self._make_temp_patchset(Path(td))
            (pdir / "sub.patch").write_text("# tampered\n", encoding="utf-8")

            rc, res = self._run_main_json(["--manifest", str(mpath), "--verify-only", "--json"])
            self.assertEqual(rc, apply_b50.EXIT_SAFETY, res)
            self.assertFalse(res["ok"])
            self.assertTrue(any("SHA-256 mismatch" in e for e in res["errors"]))

    def _verify_manifest_cli(self, manifest, expected_rc):
        proc = subprocess.run(
            [sys.executable, apply_b50.__file__, "--manifest", str(manifest), "--verify-only", "--json"],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(proc.returncode, expected_rc, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["ok"], expected_rc == 0)
        return report["errors"]

    def test_manifest_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._verify_manifest_cli(root / "missing.json", 2)
            for name in ("ordinary", "not found"):
                with self.subTest(directory=name):
                    path = root / name / "bad.json"
                    path.parent.mkdir()
                    path.write_text("{", encoding="utf-8")
                    self.assertIn("Invalid JSON", self._verify_manifest_cli(path, 3)[0])

            _, manifest, patches = self._make_temp_patchset(root)
            self.assertEqual(self._verify_manifest_cli(manifest, 0), [])
            (patches / "sub.patch").unlink()
            self.assertIn("sub.patch", self._verify_manifest_cli(manifest, 2)[0])

    def test_manifest_cli_field_types(self):
        with tempfile.TemporaryDirectory() as td:
            _, manifest, _ = self._make_temp_patchset(Path(td))
            original = manifest.read_text(encoding="utf-8")
            for key, value in (
                ("schema_version", True), ("schema_version", 1.0),
                ("id", None), ("patch", []), ("upstream_url", {}),
                ("base_commit", int("1" * 40)), ("base_commit", "a" * 40 + "\n"),
                ("target_relpath", False), ("sha256", int("1" * 64)),
            ):
                with self.subTest(key=key, value=value):
                    doc = json.loads(original)
                    target = doc if key == "schema_version" else doc["patches"][1]
                    target[key] = value
                    manifest.write_text(json.dumps(doc), encoding="utf-8")
                    errors = self._verify_manifest_cli(manifest, 3)
                    self.assertIn(key, errors[0])
                    if key != "schema_version":
                        self.assertIn("patches[1]", errors[0])

            doc = json.loads(original)
            del doc["patches"][1]["id"]
            manifest.write_text(json.dumps(doc), encoding="utf-8")
            self.assertIn("missing key 'id'", self._verify_manifest_cli(manifest, 3)[0])

    def test_verify_only_rejects_invalid_patch_byte_counts(self):
        with tempfile.TemporaryDirectory() as td:
            _, mpath, _ = self._make_temp_patchset(Path(td))
            doc = json.loads(mpath.read_text(encoding="utf-8"))
            entry = doc["patches"][1]
            size = entry["bytes"]
            for value in (None, True, False, -1, str(size), size + 0.5, [], {}):
                with self.subTest(value=value):
                    entry["bytes"] = value
                    mpath.write_text(json.dumps(doc), encoding="utf-8")
                    rc, res = self._run_main_json(["--manifest", str(mpath), "--verify-only", "--json"])
                    self.assertEqual(rc, apply_b50.EXIT_SAFETY, res)
                    self.assertFalse(res["ok"])
                    self.assertTrue(any("patches[1]" in e and "bytes" in e for e in res["errors"]))

    def test_rejects_binary_patch_hunk(self):
        with tempfile.TemporaryDirectory() as td:
            _, mpath, pdir = self._make_temp_patchset(Path(td))
            bad = b"diff --git a/x b/x\nGIT binary patch\nliteral 0\n"
            (pdir / "sub.patch").write_bytes(bad)
            doc = json.loads(mpath.read_text(encoding="utf-8"))
            doc["patches"][1]["bytes"] = len(bad)
            doc["patches"][1]["sha256"] = hashlib.sha256(bad).hexdigest()
            mpath.write_text(json.dumps(doc), encoding="utf-8")

            rc, res = self._run_main_json(["--manifest", str(mpath), "--verify-only", "--json"])
            self.assertEqual(rc, apply_b50.EXIT_SAFETY, res)
            self.assertFalse(res["ok"])
            self.assertTrue(any("Binary diff hunk" in e for e in res["errors"]))

    def test_atomic_check_prevents_partial_apply_on_conflict(self):
        with tempfile.TemporaryDirectory() as td:
            ws, mpath, _ = self._make_temp_patchset(Path(td))
            # Introduce conflicting edit in repo #2 (`work/sub/sub.c`)
            (ws / "work/sub/sub.c").write_text("int x = 999;\n", encoding="utf-8")

            rc, res = self._run_main_json(
                ["--manifest", str(mpath), "--workspace", str(ws), "--apply", "--json"]
            )
            self.assertEqual(rc, apply_b50.EXIT_SAFETY, res)
            self.assertFalse(res["ok"])
            self.assertTrue(any("git apply --check failed" in e for e in res["errors"]))
            # Repo #1 must STILL be completely untouched!
            self.assertEqual((ws / "hello.txt").read_text(encoding="utf-8"), "line1\nline2\n")
            self.assertFalse((ws / "added.txt").exists())

    def test_clone_refuses_existing_git_workspace(self):
        with tempfile.TemporaryDirectory() as td:
            ws, mpath, _ = self._make_temp_patchset(Path(td))
            rc, res = self._run_main_json(
                ["--manifest", str(mpath), "--workspace", str(ws), "--clone", "--dry-run", "--json"]
            )
            self.assertEqual(rc, apply_b50.EXIT_SAFETY, res)
            self.assertFalse(res["ok"])
            self.assertTrue(any("already contains a git repository" in e for e in res["errors"]))


class TestPrivatePersonalBuildWorkflow(unittest.TestCase):
    WORKFLOW_PATH = SKILL_DIR / "resources" / "private-personal-build.yml"

    def _extract_run_blocks(self, text: str) -> list[str]:
        blocks: list[str] = []
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            m = re.match(r"^(\s*)run:\s*\|\s*$", lines[i])
            if not m:
                i += 1
                continue
            indent = len(m.group(1))
            i += 1
            raw_block: list[str] = []
            block_indent: int | None = None
            while i < len(lines):
                ln = lines[i]
                if ln.strip() == "":
                    raw_block.append("")
                    i += 1
                    continue
                cur_indent = len(ln) - len(ln.lstrip(" "))
                if cur_indent <= indent:
                    break
                if block_indent is None:
                    block_indent = cur_indent
                raw_block.append(ln[block_indent:])
                i += 1
            blocks.append("\n".join(raw_block) + "\n")
        return blocks

    def _extract_python_heredocs(self, shell_blocks: list[str]) -> list[str]:
        py_scripts: list[str] = []
        for blk in shell_blocks:
            for m in re.finditer(r"<<'PY'\n(.*?)\nPY(?:\n|$)", blk, flags=re.S):
                py_scripts.append(m.group(1) + "\n")
        return py_scripts

    def test_workflow_dispatch_only_compliance_guard_and_shell_python_syntax(self):
        import ast

        self.assertTrue(self.WORKFLOW_PATH.is_file(), f"Missing {self.WORKFLOW_PATH}")
        self.assertFalse((REPO_ROOT / ".github").exists(), "Public repo must keep Actions tab clean without .github/")
        text = self.WORKFLOW_PATH.read_text(encoding="utf-8")

        # 1. Must trigger ONLY on workflow_dispatch (never push / pull_request / schedule)
        on_section = re.search(r"^on:\n((?:  .*\n)+)", text, flags=re.M)
        self.assertIsNotNone(on_section)
        on_body = on_section.group(1)
        self.assertIn("workflow_dispatch:", on_body)
        for forbidden_trigger in ("push:", "pull_request:", "pull_request_target:", "schedule:"):
            self.assertNotIn(forbidden_trigger, on_body)

        # 2. Must define all 5 required inputs & defaults
        for required_token in (
            "data_gib:",
            'default: "128"',
            '- "306"',
            "boot_profile:",
            'default: "appstore"',
            '- "perf"',
            "firmware_release_tag:",
            'default: "my-device-fw"',
            "ipsw_url:",
            "runner:",
            'default: "macos-26"',
            '- "macos-27"',
        ):
            self.assertIn(required_token, text)

        # 3. Step 1 must enforce dual private-repository compliance guard before checkout/build
        blocks = self._extract_run_blocks(text)
        self.assertGreaterEqual(len(blocks), 6)
        first_run = blocks[0]
        self.assertIn('gh api "repos/${REPO_SLUG}" --jq \'.private\'', first_run)
        self.assertIn('"${EVENT_PRIVATE}" != "true"', first_run)
        self.assertIn('"${API_PRIVATE}" != "true"', first_run)
        self.assertIn("exit 1", first_run)
        self.assertLess(text.index("Enforce private repository compliance guard"), text.index("actions/checkout@v4"))

        # 4. Every `run: |` shell script must pass `bash -n` and every embedded `<<'PY'` must pass `ast.parse`
        for idx, blk in enumerate(blocks):
            sanitized = re.sub(r"\$\{\{[^}]+\}\}", "GHA_EXPR", blk)
            res = subprocess.run(["bash", "-n"], input=sanitized, text=True, capture_output=True)
            self.assertEqual(res.returncode, 0, f"bash -n failed on run block #{idx}: {res.stderr}")

        self.assertIn("bbr.prune_job_launch_events(", text)

        py_heredocs = self._extract_python_heredocs(blocks)
        self.assertGreaterEqual(len(py_heredocs), 5)
        for idx, py_src in enumerate(py_heredocs):
            ast.parse(py_src, filename=f"private-personal-build.yml:py_heredoc_{idx}")

    def test_workflow_firmware_auto_pinner_and_profile_toml_generator_execute_cleanly(self):
        text = self.WORKFLOW_PATH.read_text(encoding="utf-8")
        blocks = self._extract_run_blocks(text)
        self.assertIn("bbr.prune_job_launch_events(", text)

        py_heredocs = self._extract_python_heredocs(blocks)

        fw_pinner_src = next(s for s in py_heredocs if "REQUIRED_FIRMWARE" in s)
        toml_gen_src = next(s for s in py_heredocs if "APPSTORE_EXTRA" in s)

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            unpack = base / "unpack" / "nested"
            ws = base / "ws"
            cfg = ws / "board/opd2515/configs"
            unpack.mkdir(parents=True)
            cfg.mkdir(parents=True)

            # Seed baseline pins (with different hashes so auto-pinner exercises appending new ColorOS/unit pins)
            (cfg / "gpu-firmware.pins").write_text(
                f"{'1' * 64}  111686  gen80900_gmu.bin\n", encoding="utf-8"
            )
            (cfg / "wifi-bdf.pins").write_text("# wifi pins\n", encoding="utf-8")
            (cfg / "video-firmware.pins").write_text(
                f"{'2' * 64}  2478792  video-firmware/vpu40_1v.mbn\n", encoding="utf-8"
            )
            (cfg / "sensors-registry.pins").write_text(
                f"{'3' * 64}  620104  sensors_registry.bin\n", encoding="utf-8"
            )

            # Populate all 7 valid own-device files inside nested directory
            files_data = {
                "gen80900_gmu.bin": b"G" * (64 * 1024),
                "gen80900_sqe.fw": b"S" * (64 * 1024),
                "gen80900_zap.mbn": b"Z" * (12 * 1024),
                "bdwlan.elf": b"\x7fELF" + b"B" * (64 * 1024),
                "regdb.bin": b"R" * (16 * 1024),
                "vpu40_1v.mbn": b"V" * (1024 * 1024),
                "sensors_registry.bin": b"OPDSNSR1" + b"C" * (64 * 1024),
            }
            for fname, blob in files_data.items():
                (unpack / fname).write_bytes(blob)

            res_fw = subprocess.run(
                [sys.executable, "-c", fw_pinner_src, str(unpack.parent), str(ws)],
                text=True,
                capture_output=True,
            )
            self.assertEqual(res_fw.returncode, 0, res_fw.stderr or res_fw.stdout)
            self.assertTrue((ws / "inputs/video-firmware/vpu40_1v.mbn").is_file())
            self.assertTrue((ws / "vendor-fw-out/vpu40_1v.mbn").is_file())
            self.assertTrue((ws / "inputs/sensors-registry/sensors_registry.bin").is_file())
            self.assertTrue((ws / "vendor-fw-out/sensors_registry.bin").is_file())
            vpu_pins_txt = (cfg / "video-firmware.pins").read_text(encoding="utf-8")
            self.assertIn(
                f"{sha256_b(files_data['vpu40_1v.mbn'])}  {len(files_data['vpu40_1v.mbn'])}  video-firmware/vpu40_1v.mbn",
                vpu_pins_txt,
            )

            # Corrupt OPDSNSR1 magic -> must fail fast non-zero
            (unpack / "sensors_registry.bin").write_bytes(b"BADMAGIC" + b"C" * (64 * 1024))
            res_bad = subprocess.run(
                [sys.executable, "-c", fw_pinner_src, str(unpack.parent), str(ws)],
                text=True,
                capture_output=True,
            )
            self.assertNotEqual(res_bad.returncode, 0)

            # Test both boot_profile='appstore' (914 B) and boot_profile='perf' (816 B) TOML generation (< 1020 B)
            for profile, expect_extra, expected_bytes in (("appstore", True, 914), ("perf", False, 816)):
                out_toml = base / f"unixnu-{profile}.toml"
                res_toml = subprocess.run(
                    [sys.executable, "-c", toml_gen_src, str(REPO_ROOT), profile, str(out_toml)],
                    text=True,
                    capture_output=True,
                )
                self.assertEqual(res_toml.returncode, 0, res_toml.stderr or res_toml.stdout)
                generated = out_toml.read_text(encoding="utf-8")
                ok1, errs1 = setup_p17.validate_unixnu_toml(generated)
                ok2, errs2 = upgrade_p17.validate_unixnu_toml(generated)
                self.assertTrue(ok1, errs1)
                self.assertTrue(ok2, errs2)
                for m in re.finditer(r'^\s*args\s*=\s*"([^"]*)"', generated, flags=re.M):
                    arg_str = m.group(1)
                    self.assertEqual(len(arg_str.encode("utf-8")), expected_bytes)
                    self.assertLess(len(arg_str.encode("utf-8")), 1020)
                    self.assertIn("dpu-vrr=1", arg_str.split())
                    if expect_extra:
                        self.assertIn("ios-store-compat=1", arg_str)
                    else:
                        self.assertNotIn("ios-store-compat=1", arg_str)


class TestSkillPackageHygiene(unittest.TestCase):
    def test_all_scripts_executable_and_no_forbidden_leaks(self):
        expected_scripts = [
            "preflight_check.py",
            "backup_device.py",
            "setup_dualboot_p17.py",
            "atomic_upgrade_p17.py",
            "rollback_factory.py",
            "extract_vendor_fw.py",
            "extract_ipsw_ipados27.py",
            "extract_esp_kit.py",
            "grow_data_seed.py",
            "apply_build50_patches.py",
        ]
        for name in expected_scripts:
            sp = SCRIPTS_DIR / name
            self.assertTrue(sp.is_file(), f"Missing script {name}")
            self.assertTrue(os.access(sp, os.X_OK), f"Script not executable: {sp}")

        # Hygiene check across entire repo (no binary files, no private LAN IPs, no local user home paths).
        # Exported pure-source .patch files may include synthetic RFC1918 unit-test fixtures (e.g. 192.168.1.5)
        # and Apple's standard /Users/Shared system path, so docs/scripts strictly forbid all 192.168.x.x/10.x.x.x
        # while .patch files strictly forbid the lab subnet 192.168.0.x and any personal /Users/<name> or /home/<name>.
        common_forbidden = [
            re.compile(r"\b192\.168\.0\.\d+\b"),
            re.compile(r"/Users/(?!Shared\b)[A-Za-z0-9_.-]+"),
            re.compile(r"/home/[A-Za-z0-9_.-]+"),
        ]
        non_patch_forbidden = [
            re.compile(r"\b192\.168\.\d+\.\d+\b"),
            re.compile(r"\b10\.\d+\.\d+\.\d+\b"),
        ]
        for path in REPO_ROOT.rglob("*"):
            if not path.is_file() or "__pycache__" in path.parts or ".git" in path.parts:
                continue
            raw = path.read_bytes()
            self.assertNotIn(b"\x00", raw, f"Unexpected binary file in repo: {path}")
            if path.resolve() == Path(__file__).resolve():
                continue
            text = raw.decode("utf-8", errors="ignore")
            pats = common_forbidden if path.suffix == ".patch" else (common_forbidden + non_patch_forbidden)
            for pat in pats:
                self.assertIsNone(pat.search(text), f"Forbidden leak {pat.pattern!r} in {path}")


if __name__ == "__main__":
    unittest.main()
