# Security policy

## Supported versions

Security reports are welcome for the current public release and default branch. The project is an early MVP; no response-time or fix-time SLA is promised.

## Report privately

Please use GitHub's **Report a vulnerability** flow / private Security Advisory for this repository if it is enabled. If it is unavailable, contact a repository maintainer privately through a verified GitHub channel before publishing details. Do not post an exploitable vulnerability as a public issue first.

Include a concise description, affected version/commit, impact, safe reproduction using synthetic inputs where possible, and any proposed mitigation. Do not send secrets, credentials, personal identifiers, IMEI/serial numbers, unique NV/calibration data, private logs, proprietary firmware, or links/paths to local archives or firmware sources. Redact device-specific material.

## Scope and safe harbor

The Rust CLI in v0.0.3 is read-only with respect to devices. Do not test against devices or services you do not own or have explicit permission to assess. Do not attempt authorization bypass, anti-rollback bypass, extraction of unique device data, or destructive testing. The project does not distribute proprietary images, keys, or bypass methods.

We will acknowledge reports when practical, assess impact, and coordinate disclosure with the reporter. Public disclosure should wait until maintainers and affected parties have had a reasonable opportunity to respond.