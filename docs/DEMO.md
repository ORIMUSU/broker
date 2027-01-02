# Five-minute concept demo

> **Historical.** This page describes the earlier Guard CLI package (`0.1.0-preview.x`), not the current ORIMUSU Broker. For the current package, see the [README](../README.md) and [HTTP-SDK.md](HTTP-SDK.md).

`demo.mjs` is in the git repository, not in the npm package, and it needs the package installed next to it. From a clone of this repository, in its top directory: `npm init -y`, then `npm install --offline --ignore-scripts /path/to/ground-immune-guard-0.1.0-preview.4.tgz` (download and checksum: [Quickstart](../QUICKSTART.md)), then `node demo.mjs`. Without the package it exits 2 and says what to do. (The Linux Discord pack demo is a different command: `node examples/loopback-demo.mjs`.) No account, credential, GitHub connection or write is required.

1. Inspect the example: Agent input contains intent and a fingerprint, no credential.
2. The trusted local fixture defines one reviewed operation and one exact scope.
3. ADMITTED invokes the simulated Broker once.
4. The out-of-scope request is DENIED. The missing-review request is UNRESOLVED.
5. The Broker counter remains one; read the compact reason and result.
6. Run the GitHub mapping example: Shadow admits a synthetic reviewed intent with zero Broker calls.
7. Optional, LIMITED_BLOCKING only: run `examples/tamper-after-approval.mjs`. After admission, a substituted operation is rejected (`UNRESOLVED` / `TARGET_CHANGED`) and the trusted Broker function runs 0 times. This demonstrates preview Broker binding, not a Full IMMUNE guarantee. Default SHADOW does not exercise this path.

This is a short explanatory demo, not a measured human completion-time claim or real credential-isolation demonstration. Advanced Adaptive demos belong to separate tooling and are not needed here.
