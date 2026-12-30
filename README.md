# MOGEOSH OnePlus Recovery Toolkit

**Version:** 0.0.1 (MVP) · **License:** MIT · **Status:** read-only tooling, validation and simulation

MOGEOSH is a safety-first toolkit for inspecting Android recovery artifacts and preparing auditable recovery plans. It is not a universal phone flasher. In v0.0.1 the Rust CLI does **not** write to devices: it parses and validates input, reports host/device tooling, validates plans, and simulates scenarios.

## Safety boundary

- Read-only is the default. No Rust CLI command in this release performs device writes.
- Plans are validation artifacts, not authorization or proof that a future operation is safe.
- Generic plans must not overwrite unique per-device NV, calibration, persist, identity, security, or factory-data partitions. Never restore such data from another phone.
- Do not bypass OEM authorization, anti-rollback, verified boot, or device security. A matching image hash does not establish authenticity, compatibility, or authorization.
- Back up before any separately authorized maintenance. Verify source SHA-256, preserve an independent backup, and where a separately authorized tool performs a write, read back and compare the affected data. This toolkit does not execute that write/readback workflow.
- No proprietary firmware images, device keys, credentials, private logs, or personal device identifiers are included.

## First confirmed device

The first confirmed hardware case is OnePlus 9R **LE2100 (China)**, LPDDR5, 8 GB RAM / 128 GB storage. On that specific instance, conversion/boot with OxygenOS India **14.0.0.2401 (LE2101 EX01)** was confirmed using separate manual/reference tooling. This is not a claim that the Rust CLI performed the conversion, nor a compatibility guarantee for other units, variants, firmware, or procedures. Images and authorization-bypass steps are not published.

## Repository components

- `crates/core`: Rust parsing, validation, safety-policy, and simulation primitives.
- `crates/cli`: command-line interface and local read-only dashboard.
- `python-reference/`: readable reference implementation and synthetic test oracle; not a device writer.
- `docs/`: architecture, security model, usage, and compatibility details.

## Build and test

Windows (Rust toolchain installed):

```sh
cargo build --release
cargo test --workspace
```

The executable is `target/release/mogeosh.exe`. On Linux, install the Rust stable toolchain and run the same Cargo commands; platform-specific host-tool availability may differ. No device operation is performed by building or testing.

## CLI

```text
mogeosh version
mogeosh doctor [--json]
mogeosh gpt <FILE> [--sector-size 4096] [--base-lba 0] [--json]
mogeosh vbmeta <FILE> [--image <IMAGE>] [--partition <NAME>] [--json]
mogeosh plan <FILE> [--json]
mogeosh simulate [--scenario <NAME>] [--json]
mogeosh gui [--port 8765]
```

Run `mogeosh --help` or `<command> --help` for the installed binary's exact options. `gui` serves a local read-only dashboard on `127.0.0.1`.

## Documentation

- [User guide](docs/USER_GUIDE.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Security model](docs/SECURITY_MODEL.md)
- [Compatibility](docs/COMPATIBILITY.md)
- [Security reporting](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Version scope

- **0.0.1 — MVP:** Rust workspace, read-only CLI/GUI, parsing and validation, safety planning, simulation, and documentation.
- **0.0.2 — planned, not implemented:** improve validation coverage, diagnostics, test fixtures, and compatibility documentation. Any future device-write capability would require a separately reviewed design, explicit authorization, independent safety enforcement, and new release notes; it is not promised here.

See [LICENSE](LICENSE) (MIT).