# Security reporting policy — ORIMUSU Broker

Supported version: the latest published ORIMUSU Broker release listed in [CHANGELOG](CHANGELOG.md). Older releases may be discussed if a report still applies to the same runtime, but there is no commitment to fix every historical package. Other versions, including the earlier Guard CLI preview (`0.1.0-preview.4`), are not covered. No public support SLA is established.

**Private reporting contact: security@orimusu.com.** Do not file sensitive vulnerability details publicly, and do not send keys, tokens, passwords, private source content or raw environment dumps.


## What to report

Report credential-boundary bypass, approval or delegation bypass, kill-switch bypass, admission or dispatch substitution, replay, journal tampering that goes undetected where detection is claimed, fail-open behavior, unintended data retention, or a reproducible dependency issue.

Include:

- package version and SHA-256 digest
- OS and Node.js version
- expected and actual behavior
- minimal sanitized operation metadata
- steps for a harmless local reproduction

Prefer hashes and redacted logs. Provide sensitive details only through the private contact.

## What we will try to do

ORIMUSU Broker is a technical preview maintained by one person, so the following are goals, not promises:

- acknowledge a clearly written report when it is seen
- give the report a short tracking reference
- try to reproduce it and judge impact
- if a fix is warranted, coordinate a disclosure date with the reporter
- prefer coordinated disclosure

We do not promise a response time, a fix timeline, or a bounty. If a report cannot be reproduced from the information sent, we may ask for a clearer local reproduction or close the report as unresolved.

Do not test against third-party systems without their authorization. Do not attempt to access accounts, credentials, or hosts that you do not own.

## Scope

ORIMUSU Broker is a technical preview for local evaluation and is not production-qualified. Approval is checked by the Broker software, which verifies the owner's signed card; the operating system does not enforce it.

- In the default `light` profile, the agent and the Broker run as one OS user. A program of that user with a shell can read the Broker's files and credentials. That is a documented limit, not a vulnerability.
- The `strict` profile on Linux runs the Broker as a separate OS user. Its deployment kits are reference material, and operation with two real OS users has not been verified.
- Known limits are listed in [docs/LIMITATIONS.md](docs/LIMITATIONS.md) and [docs/GUARANTEE-BOUNDARIES.md](docs/GUARANTEE-BOUNDARIES.md).

Never include a real webhook URL in a report: a webhook URL is a bearer secret.
