# Production roadmap

The Windows/Linux toolkit remains read-only with respect to devices until a separate execution gate is met. Milestones describe deliverables, not hardware compatibility promises.

| Milestone | Scope | Acceptance gate |
| --- | --- | --- |
| 0.0.3 | Passive Windows EDL discovery, hardware-free framed-transport contract and mock, non-clobbering sparse exports | Host smoke test; synthetic fragmented I/O, timeout/disconnect, and malformed-frame tests; offline file preservation; independent review; exact-head Windows and Linux CI. |
| Next incremental release | Device selection and a read-only hardware backend; qualify it on a separate authorized stand | One target, re-enumeration invalidates the session, bounded waits and transfer sizes, no write method reachable from the CLI, no private data exported. Hardware-free tests alone cannot pass this gate. |
| Later milestones | Authorized programmer onboarding, read-only partition inventory, verifiable backups, bilingual desktop workflow | Use only documented, legitimate access. Verify partition boundaries, authenticated image provenance and a trusted backup on the stand; return an explicit refusal if authorization or hardware compatibility is unknown. |
| Stable 1.0 | Supported recovery execution, restore verification, documented compatibility, reproducible releases | Per-model hardware acceptance, independent review, signed-image verification through supported mechanisms, immutable preflight, interruption recovery and complete readback. No destructive tests on an owner's daily device without separate authorization. |

Prior manual recovery is useful evidence of format and protocol behavior, not proof that this toolkit can flash the same phone. Keep private captures, firmware, authorization material, and unique partition dumps outside the public tree.
