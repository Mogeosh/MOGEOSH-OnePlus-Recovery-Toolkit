# User guide

## Before you start

MOGEOSH v0.0.3 is for local artifact inspection, validation, planning, backup-manifest verification, sparse-layer merging, and simulation. The Rust CLI is read-only with respect to devices; it is not a flasher and does not convert or restore a phone. Use only artifacts you are authorized to access. Do not share device-unique data or proprietary firmware.

## Build

From the repository root, with Rust stable installed:

```sh
cargo build --release
cargo test --workspace
```

Windows output: `target/release/mogeosh.exe`. Linux: the same Cargo commands work with a supported Rust toolchain; `doctor` results and external host tools can differ. Tests are local and do not require a connected phone.

## Commands

Run `mogeosh --help` for exact syntax/options.

- `mogeosh version` — prints version and read-only/write status.
- `mogeosh doctor [--json]` — checks host tools and Android devices; designed not to print serial numbers. A detected device is not permission to operate on it.
- `mogeosh devices [--json]` — passive Windows Qualcomm EDL inventory. `ready_count` means no PnP error, not authorization or device readiness for recovery. Exit 0 means the query succeeded (including zero devices); exit 2 means error or unsupported platform. No COM port is opened.
- `mogeosh gpt <FILE> [--sector-size 4096] [--base-lba 0] [--json]` — parses and validates a GPT image supplied as a local file.
- `mogeosh vbmeta <FILE> [--image <IMAGE>] [--partition <NAME>] [--json]` — inspects vbmeta and optionally checks a partition-image hash. Do not interpret this as full signature/trust-chain verification.
- `mogeosh plan <FILE> [--json]` — validates a recovery-plan JSON; it never writes to a device. A valid plan is not authorization or a safety guarantee.
- `mogeosh sparse-info <FILE> [--json]` — validates and prints an Android sparse header without expanding the file.
- `mogeosh sparse-merge --out <RAW> <LAYER>... [--json]` — streams ordered sparse layers into one raw image; DONT_CARE preserves earlier bytes (the OPPO/OnePlus super layering rule). This is a file operation only and does not write a phone. The destination must be new and on a filesystem supporting hard links (e.g. NTFS). Use up to 32 layers and a maximum expanded size of 256 GiB. Unsupported checksums are refused.
- `mogeosh manifest-create <DIR> <OUT> [--json]` — creates a deterministic SHA-256 manifest for a backup directory (files sorted by path; manifest itself excluded).
- `mogeosh manifest-verify <DIR> <MANIFEST> [--json]` — checks a directory against a manifest and reports missing/mismatched/extra files.
- `mogeosh android [--json]` — read-only build/security-patch/storage diagnostics through a single connected adb device; serial numbers are not printed.
- `mogeosh simulate [--scenario <NAME>] [--json]` — runs an in-memory scenario (default: `happy`). No hardware is changed.
- `mogeosh gui [--port 8765]` — serves a local read-only dashboard at `127.0.0.1`.

Use local synthetic fixtures for learning and tests. Avoid sending untrusted files through tools you do not control. Do not expose the dashboard to a public network.

## Integrity and backup checklist

For any separately authorized maintenance outside this toolkit:

1. Confirm exact model/variant, current software, authorization, and anti-rollback constraints through an authorized source.
2. Record SHA-256 of every input and verify it against a trusted expected digest where available. Hash equality alone does not prove authenticity.
3. Create and independently retain verified backups before changes. Protect unique NV/calibration/persist/security partitions and never substitute data from another device.
4. Use only an authorized procedure/tool. This release has no write command.
5. Where that separate tool writes, read back the affected data and compare it with the intended data; retain a recovery path and verify boot/health. This toolkit does not perform that readback.

If a plan targets protected or unknown partitions, inputs disagree, or authorization is unclear, stop. Do not use this guide as instructions to defeat a service gate.