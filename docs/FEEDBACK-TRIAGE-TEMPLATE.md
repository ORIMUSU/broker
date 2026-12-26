# Offline Feedback & Boundary Triage Log Template

Use this lightweight template to record onboarding friction, guarantee-boundary questions, or cross-platform observations locally before opening an issue or summarizing a release cycle. This template requires **zero external network calls**.

See [FEEDBACK-LOOP.md](FEEDBACK-LOOP.md) for the full triage and release workflow.

---

## Entry Metadata

- **Date (YYYY-MM-DD)**:
- **Broker Version / Commit**:
- **Host Platform**: `linux` | `darwin` | `wsl2`
- **Profile**: `light` | `strict`
- **Category**: `onboarding` | `boundary-mismatch` | `documentation` | `bug` | `use-case` | `security-private`
- **Impact**: `blocks-first-run` | `weakens-guarantee` | `convenience`

## Reproduction (Offline Preferred)

- **Command executed**:
  ```bash
  # Paste exact command (redacting any tokens, keys, or personal paths)
  ```
- **Exit code**:
- **Key error line / code**:
- **Expected behavior** (cite doc section in `docs/GUARANTEE-BOUNDARIES.md` if applicable):
- **Actual behavior**:

## Triage Decision

- **Reproduced offline?**: `yes` | `no (needs-info)`
- **Action**: `fix-in-next-rc` | `update-docs` | `out-of-scope-hard-deny` | `deferred`
- **Rationale**:
- **Follow-up PR / Doc link**:

---

> **Security Reminder**: Never include credentials, API tokens, private keys, webhook URLs, or personal data in triage logs or public issues. For suspected vulnerabilities, use the private channel in [SECURITY.md](../SECURITY.md).
