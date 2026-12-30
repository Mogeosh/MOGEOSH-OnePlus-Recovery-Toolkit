# Changelog

Notable changes are recorded here. This project follows a pre-1.0 versioning approach; behavior and compatibility may change between releases.

## [0.0.3] — Passive discovery and safer offline output

- Added `devices [--json]` on Windows: anonymized Qualcomm EDL PnP counts without opening a device. Other platforms explicitly report unsupported.
- Added a receive-only Sahara frame reader and scripted mock with bounded frames, a delegated deadline and fatal transport errors. No live backend is connected.
- Sparse file export refuses existing destinations, truncated inputs, trailing bytes and unsupported checksums. Requires hard-link support and limits expanded output to 256 GiB per export.
- Added CLI-level and transport fault regressions. Device writes remain disabled.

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