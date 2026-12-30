# Security model

## Security goals

- Keep the v0.0.1 Rust CLI read-only with respect to connected devices.
- Fail closed when plan validation encounters unknown, mismatched, or protected targets.
- Avoid publishing unique device data, proprietary firmware, keys, or authorization-bypass material.
- Make the distinction between parsing/validation and actual recovery explicit.

## Assets and threats

Assets include boot-chain integrity, per-device NV and calibration, identity/security state, user data, and the authenticity of recovery inputs. Threats include wrong-device or wrong-variant targeting, corrupted or malicious artifacts, stale/mismatched backups, anti-rollback failures, destructive partition selection, accidental disclosure, and mistaking a simulator or validator for a flasher.

## Controls and limitations

- **Read-only default:** no Rust CLI command in v0.0.1 writes to a device. The GUI is local and read-only.
- **Protected unique data:** generic plans are intended to reject device-unique NV, calibration, persist, identity, security, and related factory partitions. Preserve the original device's unique data; never clone it from another device. Partition naming and policy coverage are not a complete hardware guarantee.
- **Plan checks:** validation can check declared profile/model, geometry/ranges, hashes and backup indicators. Those fields may be incomplete or incorrect; plan acceptance is not permission or proof of authenticity.
- **Integrity:** record SHA-256 for each input and backup; keep backups independent and protected; verify backup readability. If a separate, explicitly authorized tool writes data, require readback and compare it to the intended bytes, then verify device boot/health. MOGEOSH v0.0.1 does not perform writes or readback.
- **Signatures and trust:** a hash detects byte differences relative to a known digest; it does not prove who produced the image. Do not treat limited vbmeta inspection as full signature verification or chain-of-trust validation.
- **Authorization and rollback:** respect OEM/service authorization and Android Verified Boot anti-rollback controls. Do not bypass them or downgrade rollback-protected components. Stop and use an authorized vendor/service path if authorization or rollback status is uncertain.
- **Simulation:** simulator results are in-memory demonstrations, not device evidence.

## Out of scope

No universal device compatibility, complete cryptographic trust verification, OEM authorization, device write, proprietary image/key distribution, recovery guarantee, or bypass is provided. The manually confirmed OnePlus case described in compatibility documentation used separate tooling and does not change this boundary.

## Reporting

Report suspected vulnerabilities privately according to [SECURITY.md](../SECURITY.md). Do not include personal identifiers, device-unique NV data, credentials, private logs, or firmware images in an issue or report.