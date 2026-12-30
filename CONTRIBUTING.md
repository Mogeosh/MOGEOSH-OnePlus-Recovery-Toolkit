# Contributing

Thanks for helping improve MOGEOSH. Contributions should preserve the read-only and privacy boundaries described in the README and security model.

## Before opening a change

- For bugs, use the bug report template; for proposals, use the feature request template.
- Keep changes focused and explain user-visible behavior and safety implications.
- Do not add proprietary firmware, device keys, credentials, private logs, personal identifiers, IMEI/serial numbers, unique NV/calibration data, or local paths.
- Do not add authorization or anti-rollback bypasses, or imply that plan validation is authorization.
- Do not add a device-write path without a separately reviewed design and explicit project approval. No such path is part of v0.0.1.

## Development checks

Use Rust stable from the repository root:

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo build --release
```

For documentation-only changes, review links, command syntax against current CLI code, and English/Russian README consistency. Tests must use synthetic fixtures and should not require real device data.

## Pull requests

Describe the problem, scope, tests actually run, compatibility impact, and any remaining limitations. Update documentation and changelog for user-visible changes. Keep claims precise: distinguish unit-tested behavior from hardware-verified behavior. A passing test is not a universal compatibility claim.

By contributing, you agree that your contribution is provided under the repository's MIT License, subject to applicable law.