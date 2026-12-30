# Compatibility

Compatibility claims are deliberately narrow. “Verified” refers to the stated evidence only; it does not mean every feature in this repository was exercised on that device, nor does it mean the Rust CLI flashed it.

| Device / configuration | Status | Evidence and limits |
|---|---|---|
| OnePlus 9R LE2100 (China), LPDDR5, 8 GB / 128 GB | **Verified (specific instance)** | First confirmed hardware instance. Conversion/boot with OxygenOS India 14.0.0.2401 (LE2101 EX01) was manually confirmed using separate reference tooling. Not performed by the Rust CLI. No image, unique data, or bypass instructions are distributed. Not a guarantee for other LE2100 units or procedures. |
| OnePlus 9R LE2101 or other regional variants | **Limited** | The named OxygenOS India build was confirmed only in the single instance above. Other units/builds and upgrade/downgrade paths are not established. |
| Other OnePlus models, Snapdragon/SoC variants, memory/storage configurations | **Untested** | No compatibility claim. |
| Other Android devices | **Untested** | No compatibility claim. |
| Rust artifact parsing / plan validation / simulation | **Limited** | Covered by the repository's unit tests and synthetic inputs; this is not end-to-end hardware validation or proof of complete format/security coverage. |
| Windows Qualcomm EDL inventory | **Limited** | Detects OS-reported presence only. No port I/O, authorization, readback or recovery coverage. Linux reports unsupported for this command. |

## Interpretation

- A test pass establishes only what that test exercises.
- `doctor` detecting host tools or a device does not establish support or authorize action.
- A valid plan, matching SHA-256, or successful simulator run is not proof of device compatibility, image authenticity, OEM authorization, or anti-rollback eligibility.
- v0.0.3 Rust CLI has no device-write capability. Do not use the compatibility table as a flashing guide.

Report a new result with exact public model/region/build information only when safe to disclose. Never attach IMEI, serial numbers, unique NV/calibration data, private logs, proprietary firmware, credentials, or local archive/source paths.