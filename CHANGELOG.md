# Changelog

Notable changes are recorded here. This project follows a pre-1.0 versioning approach; behavior and compatibility may change between releases.

## [0.0.1] — MVP

- Initial Rust workspace with `mogeosh-core` and `mogeosh` CLI.
- Read-only `version`, `doctor`, `gpt`, `vbmeta`, and `plan` commands; in-memory `simulate`; local read-only `gui`.
- Parsing/validation and safety-plan primitives, including protection rules for unique device data.
- No Rust CLI device-write capability, proprietary firmware/key distribution, or authorization bypass.
- Public documentation and MIT license.

## [0.0.2] — Read-only diagnostics and manifests

- Added `mogeosh sparse-info` and streaming `mogeosh sparse-merge` for Android sparse layers (RAW/FILL/DONT_CARE; DONT_CARE preserves earlier bytes; CRC-chunk images are refused until CRC semantics are validated).
- Added deterministic SHA-256 backup manifests: `manifest-create` and `manifest-verify`.
- Added read-only `android` diagnostics through adb with serials hidden.
- Expanded Rust tests to 23 and retained 5 Python reference tests.
- Independent-audit hardening: recompute partition class instead of trusting plan input, validate trusted profiles and 64-hex hashes, reject writes in read-only plans; harden manifest path containment/traversal/empty manifests; atomic sparse merge with same-path refusal and CRC refusal; libavb-compatible hash/chain/property descriptors with salt support; require exactly one ready adb device; extend privacy guard with IMEI/Luhn and mixed-case identifier checks.
- Updated English/Russian README, user guide, architecture and compatibility notes.
- Still no device-write capability, proprietary firmware, keys, or authorization bypass.