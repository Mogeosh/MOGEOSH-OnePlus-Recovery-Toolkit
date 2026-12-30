# Architecture

## Scope and trust boundaries

This repository provides artifact inspection, plan validation, safety-policy primitives, simulation, and a local read-only UI. The Rust CLI in v0.0.3 does not perform device writes. A successful parse or plan validation is not authorization, compatibility proof, or a guarantee of safe recovery.

## Components

- **Rust workspace:** `crates/core` implements reusable parsing/validation primitives for GPT, AVB/vbmeta, sparse data and protocol-related formats, deterministic backup manifests, safety policy and an in-memory simulator. `crates/cli` exposes `version`, `doctor`, `gpt`, `vbmeta`, `sparse-info`, `sparse-merge`, `manifest-create`, `manifest-verify`, `android`, `plan`, `simulate`, and `gui`.
- **CLI:** file-oriented commands consume local inputs. `doctor` checks available host tools/devices while suppressing serial numbers. It does not imply a write path. `gui` binds a local HTTP dashboard at `127.0.0.1` and is read-only.
- **Python reference:** `python-reference/` is a readable reference/test oracle. Its modules are not a supported device transport or production flasher. Some helpers can construct protocol data under explicit policy inputs; that does not constitute device authorization or actual execution.
- **Tests:** Rust tests exercise synthetic and unit-level behavior. The reference code has its own tests when present. Tests do not require or authorize a phone.

## Data flow

1. User supplies an artifact or plan file.
2. CLI reads the local file and invokes a core parser or validator.
3. Core returns structured results/errors; CLI renders text or JSON.
4. `simulate` executes only an in-memory scenario. `gui` presents local read-only information.

The host inventory uses an OS metadata query and returns counts only. The core frame reader depends on a receive-only interface; it is exercised with a scripted mock, not bound to USB or COM. There is no v0.0.3 Rust transport path that sends writes to a device. Do not infer one from protocol parsers, safety-plan representations, or reference helpers.

## Safety gates

Plans are deny-by-default/read-only unless their policy inputs satisfy validation. Generic policy rejects protected unique/NV/calibration and factory partitions; known device/profile, geometry, target/range, integrity metadata, and backup evidence are relevant checks. These are software checks, not hardware-enforced gates. Policy coverage can be incomplete, names can vary, and no validation can establish OEM authorization or image provenance by itself.

Any future write feature must be a separately reviewed change with explicit user consent, verified target binding, independent enforcement of protected-partition rules, backup and integrity workflow, failure/rollback design, authorization compliance, tests, and documented supported-device scope. No such feature is included in v0.0.3.

## Build and verification

Use `cargo build --release` and `cargo test --workspace` from the repository root. Building and testing do not operate on a device. Linux can use the same commands with Rust stable; host-tool checks may differ by distribution and setup.