# Frequently asked questions

## Is this open source?

Yes. The materials in this repository are licensed under the Apache License 2.0, and ORIMUSU Broker's sources are in `src/`, `bin/`, `sdk/` and `tools/`. No third-party code is bundled. The Code of Conduct is adapted from the Contributor Covenant; see `THIRD-PARTY-NOTICES.txt` and `LICENSE`.

## Is this an antivirus?

No. ORIMUSU Broker controls which operations an AI agent can run through a configured boundary. It is not a malware scanner.

## Does it stop prompt injection?

It can keep an out-of-scope or unapproved request from running through the Broker even when an agent asks for it. It does not detect every prompt injection, and an allowed operation can still be undesirable.

## Does the agent ever see the credential?

The Broker holds service credentials and does not hand them to the agent. In the default `light` profile, however, the agent and the Broker share one OS user, so an agent with a shell can read the Broker's files. Use the `strict` profile on Linux, with a separate Broker user, before real credentials. That layout has not been verified with two real OS users.

## What happens when the Broker is unavailable?

Calls that go through it fail and nothing runs. Do not give the agent another route to the same service.

## What if the operation changes after it was approved?

An approval card is signed over the exact operation, so a different operation does not match it. On the MCP gate, a changed tool definition is refused until the owner reviews it.

## What if the Broker is compromised?

A compromised Broker can misuse the credentials it holds. Restrict remote permissions and branch rules, and plan revocation. Root compromise is outside the claimed protection.

## Can I observe before enforcing?

Yes. On the MCP gate and HTTP, `shadow` mode records what would be decided and executes nothing. `guard policy draft` builds a policy from those records ([WAVE2-ADOPTION.md](WAVE2-ADOPTION.md)).

## How do I stop everything?

`guard kill-switch engage` stops every execution entry of the workspace. Only the pinned owner key can release it ([WAVE1-SAFETY.md](WAVE1-SAFETY.md)).

## Does it send telemetry?

No. `guard-metrics` can print local Prometheus or OTLP output, which only you can forward.

## Is this production-ready?

No. It is a technical preview for local evaluation. See [Limitations](LIMITATIONS.md) and [Guarantee Boundaries](GUARANTEE-BOUNDARIES.md).
