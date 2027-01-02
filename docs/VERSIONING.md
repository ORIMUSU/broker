# Independent version identities

Earlier Guard CLI package: **0.1.0-preview.4** was the last release of that separate package (GitHub prerelease `v0.1.0-preview.4`, 2026-11-12; Apache-2.0; fixes `guard protect` on Windows). 0.1.0-preview.3 (2026-11-11) was the first Apache-2.0 tarball. 0.1.0-preview.2 (2026-11-10) and 0.1.0-preview.1 remain under the PolyForm Free Trial terms they shipped with. A Technical Preview is not a stable compatibility guarantee. Pin the exact version.

Broker pack and MCP shell (this repository's `package.json`, Linux): **0.8.0-rc1**, an unreleased candidate that is versioned separately from the Guard CLI package above (previous: 0.7.0-rc1, 0.6.0-rc2, 0.5.0-rc1, 0.4.0-rc1, 0.3.0-rc10.3, 0.3.0-rc10.2, 0.3.0-rc10.1, 0.3.0-rc10, 0.3.0-rc9, 0.3.0-rc8, 0.3.0-rc7, 0.3.0-rc6, 0.3.0-rc5, 0.3.0-rc3, 0.3.0-rc2, 0.3.0-rc1, 0.2.0-rc1). The MCP shell version (`guard-mcp --version`, `SERVER_VERSION` in `src/mcp/tool-table.mjs`) is still `0.4.0-rc1` in this tree, because that file is kept byte-identical to `0.4.0-rc1` so the tool-table pin does not change; `guard init` computes the pins for a new workspace. `guard-mcp --version` and `mcp-shell-admin --version` also print the package version after it, as in `immune-guard-mcp 0.4.0-rc1 (package 0.8.0-rc1)`. The `serverInfo.version` sent to MCP clients stays the shell version.

Guard evidence protocol: **guard-v0.1**. Product changes do not authorize rewriting existing evidence. Unsupported formats fail unresolved; never reset history to accept them.

Advanced IMMUNE evidence/schema identities remain owned by the separate protocols of Full IMMUNE, the broader unpublished system, which is not in this repository. Guard neither redefines their versions nor automatically migrates their journals. The legacy compatibility adapter maps operation fields only. Follow that module's explicit compatibility rules before importing advanced evidence.

The earlier Guard CLI package kept `"private": true` so it could not be published to the npm registry by accident. The current `orimusu-broker` package does not set `private`. 0.1.0-preview.2 used `license: "SEE LICENSE IN LICENSE"` with PolyForm Free Trial 1.0.0 in that tarball. 0.1.0-preview.1 still carries the earlier `UNLICENSED` placeholder in its package metadata; the license text shipped with that release governs that artifact historically. From 0.1.0-preview.3 the package `license` field is `Apache-2.0` and the Apache-2.0 text ships as `LICENSE`. Any licensing or contact change produces a new immutable preview version.

## Release source commits

Release notes name the commit of the public repository that the release tag points to. When a release was built from a commit that is not in the public repository, they name both commits and the Git tree they share.

| Release | Public commit | Build commit | Shared Git tree |
|---|---|---|---|
| `0.7.0-rc1` | `ffc99cbf6961854877d26eda1c4ce02ea4c4b395` (tag `v0.7.0-rc1`) | `149be8282c179e0b62573b705a7a18f5d5a6508b` (not in the public repository) | `58c5bcb95d398c1ebaa608a4f1d2690899541661` |
