# Cross-Platform Compatibility Matrix & Verification Plan

ORIMUSU Broker is designed around POSIX file permissions (`0600`/`0700`), Unix domain socket peer credentials, and (for `strict`) Linux OS-user separation. The optional agent sandbox of the strict profile uses Linux kernel namespaces through `bwrap`.

## 1. Support Matrix

| Platform | `light` Profile | `strict` Profile | Notes & Fail-Closed Guarantees |
|---|---|---|---|
| **Linux (x86_64 / arm64)** | Supported | Supported (separate OS user) | Full verification target. The optional agent sandbox needs `bwrap` and unprivileged user namespaces. |
| **macOS / Darwin (Apple Silicon / Intel)** | Supported | Fail-Closed (`GUARD_STRICT_LINUX_ONLY`) | Socket path limit is **104 bytes** (103 usable + NUL). Use short socket directories. |
| **Windows via WSL2 (Linux FS, e.g. `~/guard-ws`)** | Supported | Supported (separate OS user); the optional agent sandbox fails closed (`STRICT_SANDBOX_UNAVAILABLE`) without `bwrap` and user namespaces | Workspace MUST live on the WSL2 Linux filesystem; `/mnt/<drive>/...` (DrvFs) is rejected Fail-Closed (`GUARD_WSL_DRVFS`). |
| **Native Windows (`win32`)** | Fail-Closed (`GUARD_UNSUPPORTED_OS`) | Fail-Closed (`GUARD_UNSUPPORTED_OS`) | POSIX `0600`/`0700` and `SO_PEERCRED` are unavailable natively; run inside WSL2. |

## 2. Platform Boundaries Checked Automatically

Run the compatibility checker from a source checkout. It is not part of the release package.

```bash
node tools/check-platform-compat.mjs
node tools/check-platform-compat.mjs --json
```

The checker verifies:
1. **Unix Socket Path Length Limits**: Linux `108B` (`107` usable UTF-8 bytes) vs macOS `104B` (`103` usable UTF-8 bytes) via `src/platform.mjs`.
2. **Non-Linux `strict` Fail-Closed Behavior**: Confirms `darwin` returns `GUARD_STRICT_LINUX_ONLY`, `win32` returns `GUARD_UNSUPPORTED_OS`, WSL2 `/mnt/c/...` returns `GUARD_WSL_DRVFS`, and missing `bwrap` returns `STRICT_SANDBOX_UNAVAILABLE` with zero silent fallback.
3. **Path Portability**: Scans `src/` and `tools/` for hardcoded non-portable drive paths while isolating intentional Linux-only modules.
4. **File Mode & Line-Ending Hygiene**: Verifies `100755` executable bits on `bin/*`, CLI `tools/*.mjs`, and `packaging/build-rc-pack.sh`, and enforces `LF` (`0` `CRLF` files) across `bin/`, `src/`, `tools/`, and `docs/`.

## 3. macOS & WSL2 Verification Plan

`tools/check-platform-compat.mjs` is repository-only, so these steps use a source checkout. `tools/conformance-kit.mjs` also ships in the release package.

1. **macOS (Apple Silicon / Darwin)**:
   - Install Xcode Command Line Tools (`cc --version`).
   - Set a short `TMPDIR` / `GUARD_TEST_SOCK_DIR` (< 70 bytes so socket paths remain well below 103 bytes).
   - Run `node tools/check-platform-compat.mjs` and `node tools/conformance-kit.mjs` (confirming `opt_in_agent_sandbox` reports `SKIPPED_NO_BWRAP`, the verdict is `CONFORMANT_PARTIAL` with exit code 3, and all other suites PASS).
2. **Windows (WSL2 Ubuntu)**:
   - Clone into the Linux filesystem (`~/orimusu-broker`, never `/mnt/c/...`).
   - Run `node tools/check-platform-compat.mjs` and `node tools/conformance-kit.mjs`.
   - If `bwrap` is installed and unprivileged user namespaces are enabled, confirm `opt_in_agent_sandbox` PASSES; otherwise confirm explicit `SKIPPED_NO_BWRAP` / `STRICT_SANDBOX_UNAVAILABLE` Fail-Closed behavior.
