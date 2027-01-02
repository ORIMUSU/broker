# Roadmap

This document describes direction. It is **not a commitment**, a schedule, or a feature list for a future release. Items may be delayed, changed, or dropped.

ORIMUSU Broker is a technical preview for local evaluation and is not production-qualified.

## In this repository

- The ORIMUSU Broker package: the execution engine, the MCP shell, the generic MCP gate, the loopback HTTP surface and the `guard` command.
- Owner-signed approvals and grants, a workspace kill switch, secrets DLP, information-flow tracking and HMAC-chained journals.
- External journal anchors, signed workspace backup and evidence export.
- Reference deployment kits for the `strict` profile.
- Documentation, examples and packaging scripts under the Apache-2.0 license.

## Not in this repository

- Full IMMUNE, including its Recovery, Governance and Adaptive layers.
- A qualified, dedicated Broker host or a credential provisioning service.
- A deployed witness under its own OS user or a live remote anchor repository.
- Cryptographic signing of releases.
- Production certification, a support SLA, or a promise of API stability.

## Directions under consideration

- Runs of the current version against real external services.
- Verification of the `strict` layout with separate OS users and of the deployment kits on real hosts.
- Signing or attestation for release artifacts.
- Cloud WORM storage and a public transparency log for journal anchors.
- An independent external security audit.

If a direction is accepted, it will appear as a change in the changelog and a new version.
