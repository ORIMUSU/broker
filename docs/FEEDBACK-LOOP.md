# Feedback Loop: From Real User Reports to the Next Release

ORIMUSU Broker (Broker) improves from what real users actually hit. This page describes how a report becomes a change in an upcoming release. It is a working process for a technical preview maintained by a small team, not a support contract: no response time or fix timeline is promised.

## 1. Where to report

| You want to report | Use | Notes |
|---|---|---|
| Setup, recipe or CLI friction (something was confusing, failed, or took too long) | Onboarding friction form (`.github/ISSUE_TEMPLATE/onboarding-friction.yml`) | Include the command, the exit code and the error line |
| A question about what is guaranteed, or a non-sensitive security observation | Guarantee boundary form (`.github/ISSUE_TEMPLATE/security-boundary.yml`) | See [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md) |
| A feature request, a new domain adapter, or a real-world workflow | Use case and feedback form (`.github/ISSUE_TEMPLATE/use-case-feedback.yml`) | Describe the workflow, not only the feature |
| A suspected vulnerability, or anything involving credentials | Private report via [SECURITY.md](../SECURITY.md) (security@orimusu.com) | **Never** put vulnerability details, tokens, keys or webhook URLs in a public issue |

The issue templates live in the source repository under `.github/ISSUE_TEMPLATE/`. If you installed a release tarball, which does not include `.github/`, use the repository's issue page or the contact in [SECURITY.md](../SECURITY.md).

Before posting, remove tokens, passwords, private keys, webhook URLs, personal data and private source code. Prefer hashes and redacted logs.

## 2. Triage

Each report is labeled and sorted:

1. **Security first.** Anything that suggests a bypass, leak, fail-open or credential exposure is moved to the private security process and removed from public view where the platform allows it.
2. **Classify.** `onboarding`, `boundary-mismatch` (behavior differs from the documented guarantee), `documentation`, `bug`, or `use-case`.
3. **Reproduce offline.** Maintainers reproduce with the offline recipes and practice upstreams where possible. A report that cannot be reproduced is marked `needs-info` and the reporter is asked for a minimal local reproduction.
4. **Rate impact.** Does it block a first run, weaken a stated guarantee, or only affect convenience?

## 3. Decide and schedule

- **Blocks onboarding or contradicts a documented guarantee:** fixed or documented in the next release candidate.
- **Documentation gap:** the relevant page (often [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md) or a recipe README) is corrected, even when no code changes.
- **Use case or adapter request:** recorded with the workflow it serves and weighed against the current scope; requests outside the scope (for example hard-denied operations) are answered with the reason.
- **Out of scope for this preview:** closed with an explanation, and kept in the record if it matters for a later stage.

## 4. Verify and release

1. The fix is made on a branch and checked with the offline test suites, the attack-blocking matrix and the affected recipes.
2. Where a guarantee boundary changes, [GUARANTEE-BOUNDARIES.md](GUARANTEE-BOUNDARIES.md) is updated in the same change, separating verified results from unverified areas.
3. Independent verification reviews the change before release.
4. The release notes name the reports that were addressed, and the original issue is closed with a link to the fixing change.

## 5. Close the loop

Reporters are told what happened to their report: fixed, documented, scheduled, or declined with a reason. Repeated friction on the same step is treated as a signal that the step itself should change, not only its documentation.

For offline local friction and boundary logging before filing an issue, see [FEEDBACK-TRIAGE-TEMPLATE.md](FEEDBACK-TRIAGE-TEMPLATE.md).
