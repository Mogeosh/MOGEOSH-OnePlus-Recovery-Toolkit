# Changelog

Notable changes are recorded here. This project follows a pre-1.0 versioning approach; behavior and compatibility may change between releases.

## [0.0.1] — MVP

- Initial Rust workspace with `mogeosh-core` and `mogeosh` CLI.
- Read-only `version`, `doctor`, `gpt`, `vbmeta`, and `plan` commands; in-memory `simulate`; local read-only `gui`.
- Parsing/validation and safety-plan primitives, including protection rules for unique device data.
- No Rust CLI device-write capability, proprietary firmware/key distribution, or authorization bypass.
- Public documentation and MIT license.

## [0.0.2] — Planned

Not released or implemented. Proposed focus: broader validation tests, diagnostics, synthetic fixtures, and compatibility documentation. Scope may change. No device-write feature is promised.