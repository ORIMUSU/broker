# Roadmap

This document describes direction. It is **not a commitment**, a schedule, or a feature list for a future release. Items may be delayed, changed, or dropped. Dates in other documents (for example a Product Hunt launch) are separate operational plans and do not become promises here.

ORIMUSU Broker is a **Technical Preview**. The Guard CLI package (`0.1.0-preview.4`) ships a **simulated Broker**. This repository also holds a Linux Broker pack and an MCP shell (release candidate) with a real Broker process: it can run git pushes (including over HTTPS), a Discord post, and Slack and GitHub API calls (releases and pull requests) after the owner signs the exact card or within an owner-signed, budgeted grant. The real service origins are accepted only when the Broker owner enables them; the recorded verification uses local repositories and local HTTPS fakes, not live accounts. It is for local evaluation. It is not production-qualified.

## In this repository

Facts about what you can read and run today (current published package: `0.6.0-rc2`; local GA hardening in progress; legacy Guard CLI package: `0.1.0-preview.4`):

- Documentation, examples, packaging scripts, and community files for ORIMUSU Broker.
- A three-valued verdict: ADMITTED, DENIED, UNRESOLVED. Missing evidence is not treated as allow.
- Default SHADOW (observe only).
- Optional LIMITED_BLOCKING with a local simulated Broker.
- Preview Broker binding that rejects a changed operation after admission (`TARGET_CHANGED`) in LIMITED_BLOCKING.
- GitHub metadata mapping in the Guard CLI package, which has no GitHub write transport. The Broker pack has one for git pushes (local or HTTPS), GitHub releases and pull requests, and a Slack Bot API transport (the real services are reachable only when the Broker owner sets `real_endpoint: true`).
- An Apache-2.0 license for the materials in this repository.
- Historical checksums and validation records for earlier preview tarballs.
- Linux Broker pack and MCP shell (published release candidate `0.6.0-rc2`, with GA hardening in progress): owner-signed cards for outward actions (11 gated tools, including `git_push_commits`), an evidence row for every read, and a `guard` command (`node bin/guard.mjs`) for a first protected run. See `docs/MCP-QUICKSTART.md`.
- A generic MCP gate for any stdio MCP server (`ALLOW` / `LOGGED` / `APPROVE` / `DENY`, owner-signed tool pins), with a memory write ledger, credential refusal and a read notice for memory servers (docs/MEMORY-OPS.md).
- Approval tools: budgeted grants (`guard grant`), per-kind logged paths (empty by default), batch approval of up to 10 same-kind cards, interactive approval, a metadata-only notification hook and `guard-metrics`.
- Tier 2 journal anchors (a witness daemon and an anchor repository), `guard harden` and `guard doctor --profile strict`.

## Not in this repository

- Full IMMUNE, including its Recovery, Governance and Adaptive layers.
- A qualified, dedicated Broker host or a credential provisioning service. The runs against real GitHub and Slack are limited to those named by version in [docs/LIMITATIONS.md](docs/LIMITATIONS.md); a first strict-mode install and trials with a real third-party MCP server are not part of the recorded verification.
- A deployed witness under its own OS user or a live remote anchor repository (both need operator setup with privileges).
- Physical or OS-level credential isolation, cryptographic signing of releases, or an npm registry package.
- The TypeScript sources used to produce the installable `dist/` build (they ship inside the release tarball, not in this git repository).
- Production certification, a support SLA, or a promise of API stability.

## Directions under consideration

These are topics the maintainer wants to explore. None of them is scheduled:

- Publishing more of the source that produces `dist/`, if that can be done without pulling unpublished Full IMMUNE code into this tree.
- Additional local examples, including the post-admission substitution example already in `examples/`.
- Signing or attestation for release artifacts.
- Cloud WORM storage and a public transparency log (for example Rekor) for journal anchors.
- An npm registry publication decision (not part of this preview as it stands).
- A production deployment of the MCP shell's approval receiver (it exists and is tested locally), and runs against real external services.
- Independent qualification of a dedicated Broker deployment — a separate body of work, not a switch in this package.

If a direction above is later accepted, it will appear as a concrete change in the changelog and a new immutable preview version. Until then, please treat this file as context for discussion, not as a plan you can depend on.
