#!/usr/bin/env python3
"""Read-only preflight checker for OPPO Pad Mini (OPD2515) iPadOS 27 dual-boot.

Safety guarantee:
  100% READ-ONLY. Never writes to any block device, GPT sector, partition,
  BOOTENTRIES file, or device setting.

Exit codes:
  0: All mandatory preflight gates passed.
  1: Runtime / ADB communication failure.
  2: Invalid CLI arguments.
  3: Hard safety-gate refusal (wrong model/device, locked BL, no root,
     p17 misconfigured as EF00, missing BOOTENTRIES, or insufficient p16 headroom).
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import subprocess
import sys
from typing import Any

EXIT_OK = 0
EXIT_RUNTIME = 1
EXIT_USAGE = 2
EXIT_SAFETY = 3

GIB = 1024 ** 3
MIB = 1024 ** 2
SECTOR_SIZE = 4096
P17_SIZE_BYTES = 512 * MIB
P17_SECTORS_4K = P17_SIZE_BYTES // SECTOR_SIZE

ALLOWED_MODEL = "OPD2515"
ALLOWED_DEVICE = "OP6548L1"
ALLOWED_P17_GUID = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
FORBIDDEN_EF00_GUID = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
SHNGDATA_OFFSET_4K_BLOCKS = (20 * GIB) // SECTOR_SIZE


def min_unixnu_bytes(data_gib: int) -> int:
    """Return strict minimum p16 unixnu byte size for a given SHNGDATA GiB seed."""
    pages = (data_gib * GIB) // SECTOR_SIZE
    bitmap_blocks = (pages + 32767) // 32768
    return 20 * GIB + (1 + bitmap_blocks + pages) * SECTOR_SIZE + 1 * GIB


def detect_storage_sku(lun0_bytes: int) -> dict[str, Any]:
    """Auto-detect OPD2515 256 GB vs 512 GB UFS 4.0 LUN0 storage SKU."""
    gib = lun0_bytes / GIB
    if lun0_bytes >= 400 * GIB:
        return {
            "sku": "512GB",
            "lun0_bytes": lun0_bytes,
            "lun0_gib": round(gib, 2),
            "default_data_gib": 306,
            "recommended_p16_gib": [328],
        }
    if 200 * GIB <= lun0_bytes < 400 * GIB:
        return {
            "sku": "256GB",
            "lun0_bytes": lun0_bytes,
            "lun0_gib": round(gib, 2),
            "default_data_gib": 128,
            "recommended_p16_gib": [150, 118, 86],
        }
    return {
        "sku": "unknown",
        "lun0_bytes": lun0_bytes,
        "lun0_gib": round(gib, 2),
        "default_data_gib": 128,
        "recommended_p16_gib": [],
    }


def pick_data_gib(
    sku: str,
    p16_bytes: int,
    explicit_data_gib: int | None,
    p17_present: bool = False,
) -> int:
    """Choose the target SHNGDATA GiB size based on explicit flag or SKU/p16.

    When p17 already exists, its 512 MiB was carved out of p16 by an earlier
    setup run (headroom in run_preflight() already uses shrink_needed=0 on that
    path). Reserving it a second time makes a 256GB dual-boot install with a
    149.5 GiB p16 silently downgrade the default from 128 to 96 GiB.
    """
    if explicit_data_gib is not None:
        return explicit_data_gib
    if sku == "512GB":
        return 306
    if sku == "256GB":
        reserve = 0 if p17_present else P17_SIZE_BYTES
        for candidate in (128, 96, 64):
            if p16_bytes - reserve >= min_unixnu_bytes(candidate):
                return candidate
        return 128
    return 128


def parse_sgdisk_info(output: str) -> dict[str, Any] | None:
    """Parse `sgdisk -i <N> /dev/block/sda` output."""
    if not output or "does not exist" in output.lower() or "out of range" in output.lower():
        return None
    guid_m = re.search(r"Partition GUID code:\s*([0-9A-Fa-f-]+)\s*\(([^)]*)\)", output)
    uniq_m = re.search(r"Partition unique GUID:\s*([0-9A-Fa-f-]+)", output)
    first_m = re.search(r"First sector:\s*(\d+)", output)
    last_m = re.search(r"Last sector:\s*(\d+)", output)
    name_m = re.search(r"Partition name:\s*'([^']*)'", output)
    if not (guid_m and first_m and last_m):
        return None
    first_lba = int(first_m.group(1))
    last_lba = int(last_m.group(1))
    return {
        "type_guid": guid_m.group(1).upper(),
        "type_desc": guid_m.group(2).strip(),
        "unique_guid": uniq_m.group(1).upper() if uniq_m else "",
        "first_lba": first_lba,
        "last_lba": last_lba,
        "sectors": last_lba - first_lba + 1,
        "size_bytes": (last_lba - first_lba + 1) * SECTOR_SIZE,
        "name": name_m.group(1) if name_m else "",
    }


def build_adb_cmd(args: list[str], serial: str | None = None) -> list[str]:
    cmd = ["adb"]
    if serial:
        cmd.extend(["-s", serial])
    cmd.extend(args)
    return cmd


def run_adb(args: list[str], serial: str | None = None, timeout: int = 15) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        build_adb_cmd(args, serial),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def adb_getprop(prop: str, serial: str | None = None) -> str:
    res = run_adb(["shell", "getprop", prop], serial=serial)
    if res.returncode != 0:
        raise RuntimeError(f"adb getprop {prop} failed: {res.stderr.strip() or res.stdout.strip()}")
    return res.stdout.strip()


def adb_su(remote_cmd: str, serial: str | None = None, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    return run_adb(["shell", f"su -c {shlex.quote(remote_cmd)}"], serial=serial, timeout=timeout)


def check_device_identity(model: str, device: str) -> tuple[bool, str]:
    m = model.strip()
    d = device.strip()
    if m == ALLOWED_MODEL and d == ALLOWED_DEVICE:
        return True, f"Verified OPPO Pad Mini ({m} / {d})"
    if "OPD2516" in m or "OPD2516" in d:
        return False, (
            f"REFUSED: Detected OPD2516 variant (model={m!r}, device={d!r}). "
            "Only OPD2515 / OP6548L1 is supported."
        )
    return False, (
        f"REFUSED: Unsupported device (model={m!r}, device={d!r}); "
        f"required model=={ALLOWED_MODEL!r} and device=={ALLOWED_DEVICE!r}."
    )


def run_preflight(
    serial: str | None = None,
    data_gib: int | None = None,
    dry_run: bool = False,
) -> tuple[int, dict[str, Any]]:
    planned_commands = [
        build_adb_cmd(["get-state"], serial),
        build_adb_cmd(["shell", "getprop", "ro.product.model"], serial),
        build_adb_cmd(["shell", "getprop", "ro.product.device"], serial),
        build_adb_cmd(["shell", "getprop", "ro.boot.flash.locked"], serial),
        build_adb_cmd(["shell", "getprop", "ro.boot.verifiedbootstate"], serial),
        build_adb_cmd(["shell", "su -c id"], serial),
        build_adb_cmd(["shell", "su -c 'blockdev --getsize64 /dev/block/sda && blockdev --getss /dev/block/sda'"], serial),
        build_adb_cmd(["shell", "su -c 'cat /mnt/vendor/persist/efisp/BOOTENTRIES'"], serial),
        build_adb_cmd(["shell", "su -c 'sgdisk --info=16 /dev/block/sda; sgdisk --info=17 /dev/block/sda'"], serial),
    ]
    if dry_run:
        return EXIT_OK, {
            "ok": True,
            "dry_run": True,
            "serial": serial,
            "planned_commands": [" ".join(c) for c in planned_commands],
            "note": "Read-only preflight dry-run: zero ADB calls executed.",
        }

    checks: list[dict[str, Any]] = []
    report: dict[str, Any] = {
        "ok": False,
        "dry_run": False,
        "serial": serial,
        "checks": checks,
    }

    def record(name: str, passed: bool, message: str, severity: str = "error", **extra: Any) -> None:
        entry: dict[str, Any] = {"name": name, "passed": passed, "severity": severity, "message": message}
        entry.update(extra)
        checks.append(entry)

    # 1. ADB state
    try:
        st = run_adb(["get-state"], serial=serial)
    except FileNotFoundError:
        record("adb_binary", False, "adb not found in PATH; install Android Platform-Tools.")
        return EXIT_RUNTIME, report
    except subprocess.TimeoutExpired:
        record("adb_state", False, "Timed out waiting for adb get-state.")
        return EXIT_RUNTIME, report

    if st.returncode != 0 or st.stdout.strip() != "device":
        record(
            "adb_state",
            False,
            f"ADB device not ready (rc={st.returncode}, out={st.stdout.strip()!r}, err={st.stderr.strip()!r}).",
        )
        return EXIT_RUNTIME, report
    record("adb_state", True, "ADB device online in Android mode.")

    # 2. Model & device identity hard-gate
    try:
        model = adb_getprop("ro.product.model", serial=serial)
        device = adb_getprop("ro.product.device", serial=serial)
        build_id = adb_getprop("ro.build.display.id", serial=serial)
        slot_suffix = adb_getprop("ro.boot.slot_suffix", serial=serial)
        flash_locked = adb_getprop("ro.boot.flash.locked", serial=serial)
        vboot_state = adb_getprop("ro.boot.verifiedbootstate", serial=serial)
    except (RuntimeError, subprocess.TimeoutExpired) as exc:
        record("device_props", False, str(exc))
        return EXIT_RUNTIME, report

    report["device"] = {
        "model": model,
        "device": device,
        "build_id": build_id,
        "slot_suffix": slot_suffix,
        "flash_locked": flash_locked,
        "verifiedbootstate": vboot_state,
    }

    id_ok, id_msg = check_device_identity(model, device)
    record("device_identity", id_ok, id_msg, model=model, device=device)
    if not id_ok:
        return EXIT_SAFETY, report

    # 3. Bootloader unlocked hard-gate
    bl_ok = (flash_locked == "0") and (vboot_state.lower() == "orange")
    record(
        "bootloader_unlocked",
        bl_ok,
        (
            f"Bootloader unlocked (flash.locked={flash_locked}, verifiedbootstate={vboot_state})."
            if bl_ok
            else (
                f"REFUSED: Bootloader not unlocked cleanly (flash.locked={flash_locked!r}, "
                f"verifiedbootstate={vboot_state!r}; expected '0' and 'orange')."
            )
        ),
    )

    # 4. Root check
    id_res = adb_su("id", serial=serial)
    root_ok = (id_res.returncode == 0) and ("uid=0" in id_res.stdout)
    record(
        "root_access",
        root_ok,
        (
            f"Root shell verified ({id_res.stdout.strip()})."
            if root_ok
            else f"REFUSED: Root ADB unavailable (rc={id_res.returncode}, out={id_res.stdout.strip()!r})."
        ),
    )
    if not root_ok:
        return EXIT_SAFETY, report

    # 5. LUN0 capacity + sector size -> 256 GB vs 512 GB SKU auto-detect
    lun0_res = adb_su("blockdev --getsize64 /dev/block/sda && blockdev --getss /dev/block/sda", serial=serial)
    lun0_lines = [ln.strip() for ln in lun0_res.stdout.splitlines() if ln.strip()]
    if lun0_res.returncode != 0 or len(lun0_lines) < 2 or not lun0_lines[0].isdigit() or not lun0_lines[1].isdigit():
        record("lun0_geometry", False, f"Failed to query /dev/block/sda geometry: {lun0_res.stdout.strip()!r}")
        return EXIT_RUNTIME, report

    lun0_bytes = int(lun0_lines[0])
    sector_size = int(lun0_lines[1])
    sku_info = detect_storage_sku(lun0_bytes)
    report["storage"] = {**sku_info, "sector_size": sector_size, "last_lba": lun0_bytes // SECTOR_SIZE}

    sec_ok = sector_size == SECTOR_SIZE
    record(
        "lun0_sector_size",
        sec_ok,
        f"LUN0 sector size is {sector_size} B (expected {SECTOR_SIZE} B)." if sec_ok
        else f"REFUSED: Unexpected LUN0 sector size {sector_size} B (expected {SECTOR_SIZE} B).",
    )
    sku_ok = sku_info["sku"] in ("256GB", "512GB")
    record(
        "storage_sku",
        sku_ok,
        f"Auto-detected {sku_info['sku']} SKU ({sku_info['lun0_gib']} GiB, {lun0_bytes} bytes)."
        if sku_ok
        else f"REFUSED: Unrecognized LUN0 capacity {sku_info['lun0_gib']} GiB ({lun0_bytes} bytes).",
        sku=sku_info["sku"],
    )

    # 6. /mnt/vendor/persist/efisp/BOOTENTRIES & ABL_normal.efi
    efisp_res = adb_su(
        "test -f /mnt/vendor/persist/efisp/BOOTENTRIES && echo HAS_BOOTENTRIES; "
        "test -f /mnt/vendor/persist/efisp/ABL_normal.efi && echo HAS_ABL_NORMAL; "
        "cat /mnt/vendor/persist/efisp/BOOTENTRIES 2>/dev/null || true",
        serial=serial,
    )
    efisp_lines = [ln.rstrip("\r") for ln in efisp_res.stdout.splitlines()]
    has_bootentries = "HAS_BOOTENTRIES" in efisp_lines
    has_abl_normal = "HAS_ABL_NORMAL" in efisp_lines
    bootentries_body = [ln for ln in efisp_lines if ln not in ("HAS_BOOTENTRIES", "HAS_ABL_NORMAL")]
    has_unixnu_menu = any("UniXNU.efi" in ln for ln in bootentries_body)
    report["efisp"] = {
        "has_bootentries": has_bootentries,
        "has_abl_normal": has_abl_normal,
        "has_unixnu_menu": has_unixnu_menu,
        "bootentries": bootentries_body,
    }
    record(
        "efisp_bootentries",
        has_bootentries,
        (
            "Found /mnt/vendor/persist/efisp/BOOTENTRIES"
            + (" (UniXNU.efi entry present)." if has_unixnu_menu else " (UniXNU.efi entry not yet added).")
            if has_bootentries
            else "REFUSED: Missing /mnt/vendor/persist/efisp/BOOTENTRIES (GBL/SuperFb not deployed)."
        ),
    )
    record(
        "efisp_abl_normal",
        has_abl_normal,
        "Factory rescue /mnt/vendor/persist/efisp/ABL_normal.efi present."
        if has_abl_normal
        else "WARNING: /mnt/vendor/persist/efisp/ABL_normal.efi not found!",
        severity="warning" if not has_abl_normal else "info",
    )

    # 7. Existing p16 & p17 partition layout + headroom
    p16_res = adb_su("sgdisk --info=16 /dev/block/sda 2>&1 || true", serial=serial)
    p17_res = adb_su("sgdisk --info=17 /dev/block/sda 2>&1 || true", serial=serial)
    p16_info = parse_sgdisk_info(p16_res.stdout)
    p17_info = parse_sgdisk_info(p17_res.stdout)

    # Inspect SHNGROOT / SHNGDATA magic if p16 exists
    shngroot_magic = ""
    shngdata_magic = ""
    if p16_info is not None:
        magic_res = adb_su(
            "dd if=/dev/block/by-name/unixnu bs=8 count=1 2>/dev/null | tr -cd 'A-Za-z0-9'; echo ''; "
            f"dd if=/dev/block/by-name/unixnu bs=4096 skip={SHNGDATA_OFFSET_4K_BLOCKS} count=1 2>/dev/null "
            "| head -c 8 | tr -cd 'A-Za-z0-9'; echo ''",
            serial=serial,
        )
        mlines = magic_res.stdout.splitlines()
        shngroot_magic = mlines[0].strip() if len(mlines) > 0 else ""
        shngdata_magic = mlines[1].strip() if len(mlines) > 1 else ""

    report["partitions"] = {
        "p16": p16_info,
        "p17": p17_info,
        "shngroot_present": shngroot_magic == "SHNGROOT",
        "shngdata_present": shngdata_magic == "SHNGDATA",
    }

    if p16_info is None or p16_info["name"] != "unixnu":
        record(
            "p16_unixnu",
            False,
            f"REFUSED: Partition p16 'unixnu' not found on /dev/block/sda (got: {p16_info}).",
        )
    else:
        target_data_gib = pick_data_gib(sku_info["sku"], p16_info["size_bytes"], data_gib, p17_present=p17_info is not None)
        floor_bytes = min_unixnu_bytes(target_data_gib)
        shrink_needed = 0 if p17_info is not None else P17_SIZE_BYTES
        remaining_bytes = p16_info["size_bytes"] - shrink_needed
        headroom_bytes = remaining_bytes - floor_bytes
        headroom_ok = headroom_bytes >= 0
        report["partitions"]["headroom"] = {
            "target_data_gib": target_data_gib,
            "p16_bytes": p16_info["size_bytes"],
            "p16_gib": round(p16_info["size_bytes"] / GIB, 3),
            "shrink_needed_bytes": shrink_needed,
            "p16_after_shrink_bytes": remaining_bytes,
            "min_required_bytes": floor_bytes,
            "headroom_above_floor_bytes": headroom_bytes,
            "headroom_above_floor_mib": round(headroom_bytes / MIB, 2),
        }
        record(
            "p16_unixnu",
            headroom_ok,
            (
                f"p16 'unixnu' size={p16_info['size_bytes'] / GIB:.2f} GiB passes headroom check for "
                f"{target_data_gib} GiB SHNGDATA (+{headroom_bytes / MIB:.1f} MiB above strict floor"
                + (" after 512 MiB p17 shrink)." if shrink_needed else ").")
                if headroom_ok
                else (
                    f"REFUSED: p16 'unixnu' size={p16_info['size_bytes'] / GIB:.2f} GiB lacks headroom "
                    f"for {target_data_gib} GiB SHNGDATA + 512 MiB p17 (deficit={-headroom_bytes / MIB:.1f} MiB)."
                )
            ),
        )
        record(
            "p16_shngroot",
            shngroot_magic == "SHNGROOT",
            "SHNGROOT v2 magic verified at p16 offset 0."
            if shngroot_magic == "SHNGROOT"
            else f"WARNING: SHNGROOT magic not detected at p16 offset 0 (got {shngroot_magic!r}).",
            severity="warning" if shngroot_magic != "SHNGROOT" else "info",
        )

    if p17_info is not None:
        if p17_info["type_guid"] == FORBIDDEN_EF00_GUID:
            record(
                "p17_gpt_type",
                False,
                (
                    f"CRITICAL REFUSAL: Existing p17 ({p17_info['name']!r}) has FORBIDDEN GPT type "
                    f"EF00 ({FORBIDDEN_EF00_GUID})! This hijacks LUN4 efisp (sde88). "
                    f"Must be 0700 ({ALLOWED_P17_GUID})."
                ),
            )
        elif p17_info["type_guid"] != ALLOWED_P17_GUID:
            record(
                "p17_gpt_type",
                False,
                f"REFUSED: Existing p17 has unexpected GPT type {p17_info['type_guid']}; expected 0700 ({ALLOWED_P17_GUID}).",
            )
        else:
            size_ok = p17_info["size_bytes"] >= P17_SIZE_BYTES
            record(
                "p17_unixnu_esp",
                size_ok,
                (
                    f"Existing p17 '{p17_info['name']}' verified: type=0700 ({ALLOWED_P17_GUID}), "
                    f"size={p17_info['size_bytes'] / MIB:.1f} MiB."
                    if size_ok
                    else f"REFUSED: Existing p17 size {p17_info['size_bytes'] / MIB:.1f} MiB < 512 MiB."
                ),
            )
    else:
        record(
            "p17_unixnu_esp",
            True,
            "p17 unixnu_esp not yet created (ready for first-time setup_dualboot_p17.py).",
            severity="info",
        )

    hard_failures = [c for c in checks if not c["passed"] and c["severity"] == "error"]
    report["ok"] = len(hard_failures) == 0
    return (EXIT_OK if report["ok"] else EXIT_SAFETY), report


def format_human(report: dict[str, Any]) -> str:
    lines = ["=== OPD2515 iPadOS 27 Preflight Check (Read-Only) ==="]
    if report.get("dry_run"):
        lines.append("[DRY-RUN] Planned read-only commands:")
        for cmd in report.get("planned_commands", []):
            lines.append(f"  $ {cmd}")
        return "\n".join(lines)
    for c in report.get("checks", []):
        tag = "PASS" if c["passed"] else ("WARN" if c["severity"] == "warning" else "FAIL")
        lines.append(f"[{tag}] {c['name']}: {c['message']}")
    lines.append(f"Overall: {'READY' if report.get('ok') else 'BLOCKED'}")
    return "\n".join(lines)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Pure read-only preflight checker for OPPO Pad Mini (OPD2515) iPadOS 27 dual-boot."
    )
    p.add_argument("--serial", default=None, help="Target ADB device serial (-s SERIAL).")
    p.add_argument(
        "--data-gib",
        type=int,
        default=None,
        help="Explicit SHNGDATA size in GiB (e.g. 306 for 512GB, 128 or 96 for 256GB).",
    )
    p.add_argument("--dry-run", action="store_true", help="Print planned read-only ADB checks without executing.")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON output.")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.data_gib is not None and not (3 <= args.data_gib <= 1024):
        err = {"ok": False, "error": f"--data-gib must be in 3..1024 (got {args.data_gib})"}
        print(json.dumps(err, indent=2) if args.as_json else f"ERROR: {err['error']}", file=sys.stderr)
        return EXIT_USAGE

    code, report = run_preflight(serial=args.serial, data_gib=args.data_gib, dry_run=args.dry_run)
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_human(report))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
