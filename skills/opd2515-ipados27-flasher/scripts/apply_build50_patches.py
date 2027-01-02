#!/usr/bin/env python3
"""Verify, dry-run, clone, and atomically apply the Build #73 (or archived Build #72 / #70 / #69 / #51.7 / #51.3 / #50) pure-text patchset.

Strictly host-side and Python 3.9+ stdlib-only: never touches any connected device,
never downloads Apple IPSWs or OPPO/Qualcomm firmware blobs, and verifies all patch
SHA-256 digests + zero-binary hygiene + pinned upstream base commits + `git apply --check`
(including cumulative multi-patch checks per target repo) before modifying a single file on disk.

Modes:
  --verify-only         Validate manifest.json, all patch SHA-256s, UTF-8 & zero binary hunks.
  --workspace DIR --dry-run
                        Run --verify-only, verify all pinned git base commits, and run
                        `git apply --check` on every target repo without modifying files.
  --workspace DIR --apply
                        Run the full --dry-run safety gate atomically first, then apply all
                        patches cleanly via `git apply`.
  --workspace DIR --clone --apply (or --dry-run)
                        Clone pinned upstream OPPO-Pad-Mini-macOS-Release + UniXNU + submodules
                        into DIR at the exact manifest base commits before checking/applying.

Exit codes:
  0: Success.
  1: Runtime / git subprocess failure.
  2: Invalid CLI arguments or missing manifest/patch files.
  3: Invalid manifest JSON/schema or safety/integrity refusal (SHA-256 mismatch, binary patch,
     wrong base commit, or `git apply --check` failure).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

EXIT_OK = 0
EXIT_RUNTIME = 1
EXIT_USAGE = 2
EXIT_SAFETY = 3

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST = SCRIPT_DIR.parents[2] / "patches" / "build73" / "manifest.json"

BINARY_PATCH_RE = re.compile(
    r"^(?:GIT binary patch|Binary files .* differ)$", re.MULTILINE
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_git(
    args: List[str],
    cwd: Optional[Path] = None,
    timeout: int = 600,
) -> subprocess.CompletedProcess:
    cmd = ["git"]
    if cwd is not None:
        cmd += ["-C", str(cwd)]
    cmd += args
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def load_manifest(manifest_path: Path) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    errors: List[str] = []
    try:
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return None, [f"Invalid JSON in manifest {manifest_path}: {exc}"]
    if not isinstance(doc, dict):
        return None, ["Manifest root must be a JSON object"]
    if type(doc.get("schema_version")) is not int or doc["schema_version"] != 1:
        errors.append(f"Unsupported manifest schema_version: {doc.get('schema_version')!r}")
    patches = doc.get("patches")
    if not isinstance(patches, list) or not patches:
        errors.append("Manifest 'patches' must be a non-empty list")
        return None, errors
    required_keys = (
        "id",
        "patch",
        "upstream_url",
        "base_commit",
        "target_relpath",
        "bytes",
        "sha256",
    )
    for idx, entry in enumerate(patches):
        if not isinstance(entry, dict):
            errors.append(f"Manifest patches[{idx}] must be an object")
            continue
        for key in required_keys:
            if key not in entry:
                errors.append(f"Manifest patches[{idx}] missing key {key!r}")
                continue
            value = entry[key]
            if key == "bytes":
                if type(value) is not int or value < 0:  # Exclude JSON booleans.
                    errors.append(f"Manifest patches[{idx}] 'bytes' must be a non-negative integer")
            elif not isinstance(value, str):
                errors.append(f"Manifest patches[{idx}] {key!r} must be a string")
            elif key == "sha256" and not SHA256_RE.fullmatch(value.lower()):
                errors.append(f"Manifest patches[{idx}] invalid sha256: {value!r}")
            elif key == "base_commit" and not COMMIT_RE.fullmatch(value.lower()):
                errors.append(f"Manifest patches[{idx}] invalid 40-char base_commit: {value!r}")
    if errors:
        return None, errors
    return doc, []


def verify_patches(
    manifest_path: Path, doc: Dict[str, Any]
) -> Tuple[int, List[Dict[str, Any]], List[str]]:
    missing_patch = False
    patch_dir = manifest_path.parent
    results: List[Dict[str, Any]] = []
    errors: List[str] = []

    for entry in doc["patches"]:
        pid = str(entry["id"])
        pname = str(entry["patch"])
        pfile = patch_dir / pname
        expected_sha = str(entry["sha256"]).lower()
        expected_bytes = entry["bytes"]
        rec: Dict[str, Any] = {
            "id": pid,
            "patch": pname,
            "target_relpath": str(entry["target_relpath"]),
            "base_commit": str(entry["base_commit"]).lower(),
            "upstream_url": str(entry["upstream_url"]),
            "expected_bytes": expected_bytes,
            "expected_sha256": expected_sha,
            "verified": False,
        }
        if not pfile.is_file():
            missing_patch = True
            errors.append(f"[{pid}] Patch file missing: {pfile}")
            results.append(rec)
            continue
        raw = pfile.read_bytes()
        actual_bytes = len(raw)
        actual_sha = sha256_bytes(raw)
        rec["actual_bytes"] = actual_bytes
        rec["actual_sha256"] = actual_sha

        ok = True
        if actual_bytes != expected_bytes:
            errors.append(
                f"[{pid}] Size mismatch for {pname}: got {actual_bytes} B, expected {expected_bytes} B"
            )
            ok = False
        if actual_sha != expected_sha:
            errors.append(
                f"[{pid}] SHA-256 mismatch for {pname}: got {actual_sha}, expected {expected_sha}"
            )
            ok = False
        if b"\x00" in raw:
            errors.append(f"[{pid}] Binary NUL byte detected in {pname}")
            ok = False
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"[{pid}] Non-UTF-8 content in {pname}: {exc}")
            text = ""
            ok = False
        if text and BINARY_PATCH_RE.search(text):
            errors.append(f"[{pid}] Binary diff hunk detected in {pname}")
            ok = False

        rec["verified"] = ok
        results.append(rec)

    if missing_patch:
        return EXIT_USAGE, results, errors
    return (EXIT_SAFETY if errors else EXIT_OK), results, errors


def resolve_target_dir(workspace: Path, target_relpath: str) -> Path:
    rel = target_relpath.strip()
    if rel in ("", "."):
        return workspace
    return workspace / rel


def clone_pinned_workspace(
    workspace: Path, doc: Dict[str, Any]
) -> Tuple[bool, List[str], List[str]]:
    """Clone pinned upstream OPPO-Pad-Mini-macOS-Release + UniXNU + submodules into workspace."""
    steps: List[str] = []
    errors: List[str] = []
    by_rel: Dict[str, Dict[str, Any]] = {}
    for p in doc["patches"]:
        rel = str(p["target_relpath"])
        if rel in by_rel:
            prev = by_rel[rel]
            if str(prev["base_commit"]).lower() != str(p["base_commit"]).lower():
                return False, steps, [
                    f"Manifest has conflicting base_commit entries for target_relpath={rel!r}"
                ]
            continue
        by_rel[rel] = p
    root_entry = by_rel.get(".")
    unixnu_entry = by_rel.get("work/UniXNU")
    if root_entry is None:
        return False, steps, ["Manifest missing root repo entry (target_relpath='.')"]

    if (workspace / ".git").exists():
        return False, steps, [
            f"Workspace already contains a git repository ({workspace}); omit --clone to check/apply against an existing workspace."
        ]
    if workspace.exists() and any(workspace.iterdir()):
        return False, steps, [
            f"Workspace directory is not empty ({workspace}); pass a new or empty path with --clone."
        ]

    workspace.parent.mkdir(parents=True, exist_ok=True)
    res = run_git(["clone", str(root_entry["upstream_url"]), str(workspace)])
    if res.returncode != 0:
        return False, steps, [f"git clone root failed: {(res.stderr or res.stdout).strip()}"]
    steps.append(f"Cloned {root_entry['upstream_url']} -> {workspace}")

    res = run_git(["checkout", "--detach", str(root_entry["base_commit"])], cwd=workspace)
    if res.returncode != 0:
        return False, steps, [f"git checkout root base_commit failed: {(res.stderr or res.stdout).strip()}"]
    steps.append(f"Checked out root @ {str(root_entry['base_commit'])[:12]}")

    if unixnu_entry is not None:
        unixnu_dir = workspace / "work" / "UniXNU"
        unixnu_dir.parent.mkdir(parents=True, exist_ok=True)
        res = run_git(["clone", str(unixnu_entry["upstream_url"]), str(unixnu_dir)])
        if res.returncode != 0:
            return False, steps, [f"git clone UniXNU failed: {(res.stderr or res.stdout).strip()}"]
        steps.append(f"Cloned {unixnu_entry['upstream_url']} -> {unixnu_dir}")

        res = run_git(["checkout", "--detach", str(unixnu_entry["base_commit"])], cwd=unixnu_dir)
        if res.returncode != 0:
            return False, steps, [f"git checkout UniXNU base_commit failed: {(res.stderr or res.stdout).strip()}"]
        steps.append(f"Checked out UniXNU @ {str(unixnu_entry['base_commit'])[:12]}")

        res = run_git(["submodule", "update", "--init", "--recursive"], cwd=unixnu_dir, timeout=1200)
        if res.returncode != 0:
            return False, steps, [f"git submodule update failed: {(res.stderr or res.stdout).strip()}"]
        steps.append("Initialized pinned UniXNU submodules")

    # Verify every remaining patch target exists at its pinned commit; fetch+checkout if needed.
    seen_rels = {".", "work/UniXNU"}
    for entry in doc["patches"]:
        rel = str(entry["target_relpath"])
        if rel in seen_rels:
            continue
        seen_rels.add(rel)
        tdir = resolve_target_dir(workspace, rel)
        expected = str(entry["base_commit"]).lower()
        if not tdir.is_dir():
            tdir.parent.mkdir(parents=True, exist_ok=True)
            res = run_git(["clone", str(entry["upstream_url"]), str(tdir)])
            if res.returncode != 0:
                errors.append(f"[{entry['id']}] git clone failed: {(res.stderr or res.stdout).strip()}")
                continue
        head_res = run_git(["rev-parse", "HEAD"], cwd=tdir)
        cur = head_res.stdout.strip().lower() if head_res.returncode == 0 else ""
        if cur != expected:
            chk = run_git(["checkout", "--detach", expected], cwd=tdir)
            if chk.returncode != 0:
                run_git(["fetch", "--all", "--tags"], cwd=tdir, timeout=600)
                chk = run_git(["checkout", "--detach", expected], cwd=tdir)
            if chk.returncode != 0:
                errors.append(
                    f"[{entry['id']}] Could not check out {expected} in {tdir}: {(chk.stderr or chk.stdout).strip()}"
                )
                continue
            steps.append(f"Checked out {rel} @ {expected[:12]}")

    return len(errors) == 0, steps, errors


def check_workspace_and_patches(
    manifest_path: Path,
    doc: Dict[str, Any],
    workspace: Path,
    results: List[Dict[str, Any]],
) -> Tuple[bool, List[str]]:
    """Verify every target repo's exact base_commit and run `git apply --check` (including cumulative multi-patch checks)."""
    patch_dir = manifest_path.parent
    errors: List[str] = []
    by_tdir: Dict[Path, List[Tuple[str, Path, Dict[str, Any]]]] = {}

    for entry, rec in zip(doc["patches"], results):
        pid = str(entry["id"])
        pfile = patch_dir / str(entry["patch"])
        tdir = resolve_target_dir(workspace, str(entry["target_relpath"]))
        expected_commit = str(entry["base_commit"]).lower()
        rec["target_dir"] = str(tdir)
        rec["head_commit"] = None
        rec["commit_match"] = False
        rec["apply_check_ok"] = False

        if not tdir.is_dir():
            errors.append(f"[{pid}] Target directory missing: {tdir}")
            continue

        head_res = run_git(["rev-parse", "HEAD"], cwd=tdir)
        if head_res.returncode != 0:
            errors.append(
                f"[{pid}] Not a git repository at {tdir}: {(head_res.stderr or head_res.stdout).strip()}"
            )
            continue
        actual_commit = head_res.stdout.strip().lower()
        rec["head_commit"] = actual_commit
        if actual_commit != expected_commit:
            errors.append(
                f"[{pid}] Base commit mismatch in {tdir}: got {actual_commit}, expected {expected_commit}"
            )
            continue
        rec["commit_match"] = True
        by_tdir.setdefault(tdir, []).append((pid, pfile, rec))

    # Run cumulative `git apply --check` per target repo so multi-patch repos
    # (e.g., unixnu.patch + apple-auth-store.patch on work/UniXNU) are verified together.
    for tdir, group in by_tdir.items():
        if len(group) == 1:
            pid, pfile, rec = group[0]
            chk_res = run_git(["apply", "--check", str(pfile)], cwd=tdir)
            if chk_res.returncode != 0:
                detail = (chk_res.stderr or chk_res.stdout).strip()
                errors.append(f"[{pid}] git apply --check failed in {tdir}: {detail}")
                continue
            rec["apply_check_ok"] = True
            continue

        # Check cumulatively in manifest order; if combined check fails, report exact offending patch(es).
        comb_res = run_git(["apply", "--check", *[str(pf) for _, pf, _ in group]], cwd=tdir)
        if comb_res.returncode == 0:
            for _, _, rec in group:
                rec["apply_check_ok"] = True
        else:
            detail = (comb_res.stderr or comb_res.stdout).strip()
            ids = ", ".join(pid for pid, _, _ in group)
            errors.append(f"[{ids}] cumulative git apply --check failed in {tdir}: {detail}")

    return len(errors) == 0, errors


def apply_all_patches(
    manifest_path: Path,
    doc: Dict[str, Any],
    workspace: Path,
    results: List[Dict[str, Any]],
) -> Tuple[bool, List[str]]:
    patch_dir = manifest_path.parent
    errors: List[str] = []
    for entry, rec in zip(doc["patches"], results):
        pid = str(entry["id"])
        pfile = patch_dir / str(entry["patch"])
        tdir = resolve_target_dir(workspace, str(entry["target_relpath"]))
        rec["applied"] = False
        app_res = run_git(["apply", str(pfile)], cwd=tdir)
        if app_res.returncode != 0:
            detail = (app_res.stderr or app_res.stdout).strip()
            errors.append(f"[{pid}] git apply failed in {tdir}: {detail}")
            return False, errors
        rec["applied"] = True
    return True, []


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Verify, dry-run, clone, and atomically apply the Build #72 (or archived) pure-text patchset."
    )
    ap.add_argument(
        "--manifest",
        type=Path,
        default=DEFAULT_MANIFEST,
        help=f"Path to patchset manifest.json (default: {DEFAULT_MANIFEST})",
    )
    ap.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Target OPPO-Pad-Mini-macOS-Release workspace directory",
    )
    ap.add_argument(
        "--clone",
        action="store_true",
        help="Clone pinned upstream repos + UniXNU submodules into --workspace before checking/applying",
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify manifest schema, all patch SHA-256s, UTF-8, and zero binary hunks",
    )
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Verify patches, pinned base commits, and run `git apply --check` without modifying files",
    )
    mode.add_argument(
        "--apply",
        action="store_true",
        help="Atomically verify all patches & base commits first, then apply all via `git apply`",
    )
    ap.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    return ap


def emit(payload: Dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2))
        return
    status = "OK" if payload.get("ok") else "FAIL"
    print(f"[{status}] mode={payload.get('mode')} build_id={payload.get('build_id')}")
    for rec in payload.get("patches", []):
        flags = [f"verified={rec.get('verified')}"]
        if "commit_match" in rec:
            flags.append(f"commit_match={rec.get('commit_match')}")
        if "apply_check_ok" in rec:
            flags.append(f"check={rec.get('apply_check_ok')}")
        if "applied" in rec:
            flags.append(f"applied={rec.get('applied')}")
        print(f"  - {rec['id']:22s} ({rec['patch']}): {' '.join(flags)}")
    for err in payload.get("errors", []):
        print(f"  ERROR: {err}", file=sys.stderr)


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)

    mode_name = "verify-only" if args.verify_only else ("dry-run" if args.dry_run else "apply")
    if not args.verify_only and args.workspace is None:
        ap.error(f"--workspace is required with --{mode_name}")
    if args.clone and args.verify_only:
        ap.error("--clone cannot be combined with --verify-only")

    manifest_path = args.manifest.resolve()
    payload: Dict[str, Any] = {
        "ok": False,
        "mode": mode_name,
        "clone": bool(args.clone),
        "build_id": None,
        "manifest": str(manifest_path),
        "workspace": str(args.workspace.resolve()) if args.workspace is not None else None,
        "clone_steps": [],
        "patches": [],
        "errors": [],
    }

    if not manifest_path.is_file():
        payload["errors"] = [f"Manifest not found: {manifest_path}"]
        emit(payload, args.json)
        return EXIT_USAGE

    doc, load_errs = load_manifest(manifest_path)
    if doc is None:
        payload["errors"] = load_errs
        emit(payload, args.json)
        return EXIT_SAFETY

    payload["build_id"] = doc.get("build_id")

    verify_rc, results, v_errs = verify_patches(manifest_path, doc)
    payload["patches"] = results
    if verify_rc != EXIT_OK:
        payload["errors"] = v_errs
        emit(payload, args.json)
        return verify_rc

    if args.verify_only:
        payload["ok"] = True
        emit(payload, args.json)
        return EXIT_OK

    workspace = args.workspace.resolve()
    if args.clone:
        c_ok, c_steps, c_errs = clone_pinned_workspace(workspace, doc)
        payload["clone_steps"] = c_steps
        if not c_ok:
            payload["errors"] = c_errs
            emit(payload, args.json)
            return EXIT_SAFETY if any("already contains" in e or "not empty" in e for e in c_errs) else EXIT_RUNTIME

    chk_ok, chk_errs = check_workspace_and_patches(manifest_path, doc, workspace, results)
    if not chk_ok:
        payload["errors"] = chk_errs
        emit(payload, args.json)
        return EXIT_SAFETY

    if args.dry_run:
        payload["ok"] = True
        emit(payload, args.json)
        return EXIT_OK

    app_ok, app_errs = apply_all_patches(manifest_path, doc, workspace, results)
    if not app_ok:
        payload["errors"] = app_errs
        emit(payload, args.json)
        return EXIT_RUNTIME

    payload["ok"] = True
    emit(payload, args.json)
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
