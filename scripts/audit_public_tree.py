#!/usr/bin/env python3
"""Public-tree guard: rejects accidental personal data, binaries and credentials.

This is a heuristic filter, not a proof of cleanliness. It is intentionally
conservative and runs in CI for every push. It never prints matching content.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_SUFFIXES = {
    ".bin", ".img", ".elf", ".mbn", ".ofp", ".ops", ".zip", ".part",
    ".raw", ".exe", ".dll", ".pdb", ".keystore", ".jks",
}
FORBIDDEN_NAMES = {
    "id_rsa", "id_ed25519", ".env", "credentials.json", "tokens.json",
}
PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9_]{20,}")),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("windows-user-path", re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s]+")),
    ("posix-user-path", re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/[^/\s]+")),
    ("personal-lab-name", re.compile(r"OnePlus9R-Diagnostics", re.I)),
    ("phone-serial-field", re.compile(r"(?i)\b(?:qusb_bulk_cid|serialno|serial_number|imei[12]?|meid)\b\s*[:=]\s*[A-Za-z0-9._-]{6,}")),
    ("prodkey-literal", re.compile(r"PRODKEY\s*=\s*['\"][0-9A-Fa-f]{12,}")),
]
MAX_BYTES = 2 * 1024 * 1024
TEXT_SUFFIXES = {".rs", ".py", ".md", ".toml", ".yml", ".yaml", ".json", ".html", ".css", ".js", ".txt", ".xml"}


def tracked_files() -> list[Path]:
    try:
        out = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
        return [ROOT / p for p in out.decode("utf-8").split("\0") if p]
    except Exception:
        return [p for p in ROOT.rglob("*") if p.is_file() and ".git" not in p.parts and "target" not in p.parts]


def luhn_valid(value: str) -> bool:
    if len(value) != 15 or not value.isdigit():
        return False
    total = 0
    for index, ch in enumerate(reversed(value)):
        digit = int(ch)
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def main() -> int:
    problems: list[tuple[str, str]] = []
    files = tracked_files()
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        if rel == "scripts/audit_public_tree.py":
            continue
        if not path.exists():
            continue
        if path.suffix.lower() in FORBIDDEN_SUFFIXES:
            problems.append((rel, "forbidden binary/archive suffix"))
            continue
        if path.name.lower() in FORBIDDEN_NAMES:
            problems.append((rel, "forbidden credential file name"))
            continue
        size = path.stat().st_size
        if size > MAX_BYTES:
            problems.append((rel, f"file larger than {MAX_BYTES} bytes"))
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {"LICENSE", "NOTICE"}:
            continue
        try:
            text = path.read_text("utf-8", "replace")
        except OSError:
            continue
        for label, rx in PATTERNS:
            if rx.search(text):
                problems.append((rel, label))
        for match in re.finditer(r"(?<!\d)\d{15}(?!\d)", text):
            if luhn_valid(match.group(0)):
                problems.append((rel, "luhn-valid 15-digit identifier (possible IMEI)"))
    if problems:
        print("PUBLIC TREE AUDIT FAILED", file=sys.stderr)
        for rel, why in problems:
            print(f"  {rel}: {why}", file=sys.stderr)
        return 1
    print(f"public tree audit OK ({len(files)} tracked files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
