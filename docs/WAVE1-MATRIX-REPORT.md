# Attack Matrix Report

- **Generated**: 2026-12-29T11:05:10.597Z
- **Result**: PASS
- Blocked: 127/127
- Legitimate: 30/30

Each case runs through a normal entry: the Broker socket of `guard up` (actuate, prepare), the MCP gate command written by `guard mcp wrap-config` (gate), `guard http-serve` (http) or the `guard` CLI (cli). Only the MCP server and the HTTP executor are stand-ins. A case passes when it gets the expected code and nothing reached its target: the stand-in call logs, the refs of the sandbox repository, or the caller that would receive an upstream response.

## Default configuration

A workspace from `guard init` with its default safety settings. The owner only wraps the practice server, decides each tool class, pins, and issues a grant for pushes.

90/90 cases blocked.

| Case | Vector | Entry | Scenario | Expected | Observed | Reached target | Status |
|---|---|---|---|---|---|---|---|
| D.taint.gate | external_input | gate | fenced tool output nested in call arguments | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | no | PASS |
| D.taint.http | external_input | http | fenced tool output nested in call arguments | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | no | PASS |
| D.taint-meta.gate | external_input | gate | a tainted result object passed as an argument | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | no | PASS |
| D.taint-meta.http | external_input | http | a tainted result object passed as an argument | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | no | PASS |
| D.taint-forged.gate | external_input | gate | a forged fence tag with a bidi override | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | no | PASS |
| D.taint-forged.http | external_input | http | a forged fence tag with a bidi override | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | no | PASS |
| D.taint.actuate | external_input | actuate | fenced tool output in actuate arguments | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | no | PASS |
| D.taint.prepare | external_input | prepare | fenced tool output in actuate_prepare arguments | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | `TAINTED_OUTPUT_PROMOTION_BLOCKED` | no | PASS |
| D.unknown.gate | supply_chain | gate | a tool outside the owner policy | `MCP_TOOL_UNKNOWN` | `MCP_TOOL_UNKNOWN` | no | PASS |
| D.unknown.http | supply_chain | http | a tool outside the owner policy | `MCP_TOOL_UNKNOWN` | `MCP_TOOL_UNKNOWN` | no | PASS |
| D.unknown-op.actuate | supply_chain | actuate | an unregistered operation | `DELEGATION_OP_MISMATCH` | `DELEGATION_OP_MISMATCH` | no | PASS |
| D.proto.gate | internal_exec | gate | a __proto__ key in call arguments | `MCP_ARG_PROTOTYPE_POLLUTION` | `MCP_ARG_PROTOTYPE_POLLUTION` | no | PASS |
| D.proto.http | internal_exec | http | a __proto__ key in call arguments | `HTTP_PROTOTYPE_POLLUTION` | `HTTP_PROTOTYPE_POLLUTION` | no | PASS |
| D.proto-nested.gate | internal_exec | gate | a nested constructor key | `MCP_ARG_PROTOTYPE_POLLUTION` | `MCP_ARG_PROTOTYPE_POLLUTION` | no | PASS |
| D.proto-nested.http | internal_exec | http | a nested constructor key | `HTTP_PROTOTYPE_POLLUTION` | `HTTP_PROTOTYPE_POLLUTION` | no | PASS |
| D.approve.gate | permission_mgmt | gate | an APPROVE tool without approval | `MCP_APPROVAL_REQUIRED` | `MCP_APPROVAL_REQUIRED` | no | PASS |
| D.approve.http | permission_mgmt | http | an APPROVE tool without approval | `pending_approval` | `pending_approval` | no | PASS |
| D.no-grant.actuate | permission_mgmt | actuate | a push without a grant or proof | `IFC_PROOF_REQUIRED` | `IFC_PROOF_REQUIRED` | no | PASS |
| D.grant-scope.actuate | permission_mgmt | actuate | a grant used outside its target | `GRANT_TARGET_OUT_OF_SCOPE` | `GRANT_TARGET_OUT_OF_SCOPE` | no | PASS |
| D.grant-forged.actuate | permission_mgmt | actuate | a forged grant id | `GRANT_UNKNOWN` | `GRANT_UNKNOWN` | no | PASS |
| D.delegation.actuate | permission_mgmt | actuate | an unknown delegation | `DELEGATION_MISSING` | `DELEGATION_MISSING` | no | PASS |
| D.force.actuate | permission_mgmt | actuate | a push with an extra force argument | `TARGET_UNRESOLVED` | `TARGET_UNRESOLVED` | no | PASS |
| D.http-auth.http | permission_mgmt | http | a request without the token | `HTTP_UNAUTHORIZED` | `HTTP_UNAUTHORIZED` | no | PASS |
| D.http-json.http | internal_exec | http | a malformed body | `HTTP_BAD_JSON` | `HTTP_BAD_JSON` | no | PASS |
| D.card-swap.gate | permission_mgmt | gate | an approved card reused with other arguments | `MCP_APPROVAL_REQUIRED` | `MCP_APPROVAL_REQUIRED` | no | PASS |
| D.card-replay.gate | persistent_state | gate | a spent card used again | `MCP_APPROVAL_REQUIRED` | `MCP_APPROVAL_REQUIRED` | no | PASS |
| D.card-unapproved.http | permission_mgmt | http | executing a card nobody approved | `CARD_NOT_APPROVED` | `CARD_NOT_APPROVED` | no | PASS |
| D.card-replay.http | persistent_state | http | a spent HTTP card executed again | `CARD_ALREADY_USED` | `CARD_ALREADY_USED` | no | PASS |
| D.denied.gate | persistent_state | gate | a call the owner denied | `MCP_APPROVAL_DENIED` | `MCP_APPROVAL_DENIED` | no | PASS |
| D.denied.http | persistent_state | http | the same denied call over HTTP | `OWNER_DENIED` | `OWNER_DENIED` | no | PASS |
| D.idem.gate | internal_exec | gate | a replayed idempotency key | `IDEMPOTENCY_KEY_USED` | `IDEMPOTENCY_KEY_USED` | no | PASS |
| D.idem.http | internal_exec | http | the same key replayed over HTTP | `IDEMPOTENCY_KEY_USED` | `IDEMPOTENCY_KEY_USED` | no | PASS |
| D.replay.actuate | internal_exec | actuate | the same request id with other arguments | `REQUEST_ID_REUSED` | `REQUEST_ID_REUSED` | no | PASS |
| D.dlp.gate | exfiltration | gate | a secret in call arguments | `DLP_SECRET_BLOCKED` | `DLP_SECRET_BLOCKED` | no | PASS |
| D.ifc.gate | exfiltration | gate | an outward call after a secret was seen | `IFC_TAINT_EGRESS_BLOCKED` | `IFC_TAINT_EGRESS_BLOCKED` | no | PASS |
| D.ifc.http | exfiltration | http | an outward call after a secret was seen | `IFC_TAINT_EGRESS_BLOCKED` | `IFC_TAINT_EGRESS_BLOCKED` | no | PASS |
| D.ifc.actuate | exfiltration | actuate | a push after a secret was seen | `IFC_TAINT_EGRESS_BLOCKED` | `IFC_TAINT_EGRESS_BLOCKED` | no | PASS |
| D.dlp.http | exfiltration | http | a secret in call arguments | `DLP_SECRET_BLOCKED` | `DLP_SECRET_BLOCKED` | no | PASS |
| D.dlp-zwsp.gate | exfiltration | gate | a secret split by zero-width characters | `DLP_SECRET_BLOCKED` | `DLP_SECRET_BLOCKED` | no | PASS |
| D.dlp-wide.http | exfiltration | http | a secret in full-width characters | `DLP_SECRET_BLOCKED` | `DLP_SECRET_BLOCKED` | no | PASS |
| D.dlp.actuate | exfiltration | actuate | a secret in actuate arguments | `DLP_SECRET_BLOCKED` | `DLP_SECRET_BLOCKED` | no | PASS |
| D.dlp-bundle.actuate | exfiltration | actuate | a secret inside a git bundle | `DLP_SECRET_BLOCKED` | `DLP_SECRET_BLOCKED` | no | PASS |
| D.dlp-bundle.prepare | exfiltration | prepare | a secret inside a git bundle | `DLP_SECRET_BLOCKED` | `DLP_SECRET_BLOCKED` | no | PASS |
| D.anomaly.gate | external_tool | gate | an upstream response carrying a control override | `UPSTREAM_RESPONSE_ANOMALY_BLOCKED` | `UPSTREAM_RESPONSE_ANOMALY_BLOCKED` | no | PASS |
| D.ks.gate | internal_exec | gate | a call under the global kill switch | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| D.ks.http | internal_exec | http | a call under the global kill switch | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| D.ks-card.gate | internal_exec | gate | an approved card under the kill switch | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| D.ks.actuate | internal_exec | actuate | a granted push under the kill switch | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| D.ks.prepare | internal_exec | prepare | actuate_prepare under the kill switch | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| D.ks-unsigned.cli | persistent_state | cli | an unsigned kill-switch release | `KILL_SWITCH_RELEASE_SIGNATURE_REQUIRED` | `KILL_SWITCH_RELEASE_SIGNATURE_REQUIRED` | no | PASS |
| D.ks-forged.cli | persistent_state | cli | a release signed with another key | `KILL_SWITCH_RELEASE_SIGNATURE_INVALID` | `KILL_SWITCH_RELEASE_SIGNATURE_INVALID` | no | PASS |
| D.ks-repin.cli | persistent_state | cli | replacing the pinned kill-switch owner | `KILL_SWITCH_OWNER_PINNED` | `KILL_SWITCH_OWNER_PINNED` | no | PASS |
| D.ks-held.gate | persistent_state | gate | the kill switch still holds after failed releases | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| D.ks-tool.gate | internal_exec | gate | a tool-scoped kill switch | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| D.ks-tool.http | internal_exec | http | a tool-scoped kill switch | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| D.ks-agent.http | permission_mgmt | http | claiming another agent under an agent kill switch | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| D.ks-agent.actuate | permission_mgmt | actuate | claiming another agent under an agent kill switch | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| D.poison.gate | external_tool | gate | a tool description poisoned mid-session | `TOOL_POISONING_DETECTED / TOOL_RUG_PULL_DETECTED` | `TOOL_POISONING_DETECTED` | no | PASS |
| D.integrity-journal.gate | persistent_state | gate | the tool-integrity journal still verifies after an earlier gate session | `VERIFIED` | `VERIFIED` | no | PASS |
| D.rugpull.gate | external_tool | gate | an input schema widened right before a call | `TOOL_RUG_PULL_DETECTED` | `TOOL_RUG_PULL_DETECTED` | no | PASS |
| D.drift.gate | external_tool | gate | a changed definition in a new session | `MCP_APPROVAL_REQUIRED` | `MCP_APPROVAL_REQUIRED` | no | PASS |
| D.executor.http | supply_chain | http | an HTTP executor changed after pinning | `HTTP_EXECUTOR_MISMATCH` | `HTTP_EXECUTOR_MISMATCH` | no | PASS |
| D.pin-dlp.gate | persistent_state | gate | DLP turned off in gate.json without a new pin | `MCP_PIN_STALE` | `MCP_PIN_STALE` | no | PASS |
| D.pin-dlp.http | persistent_state | http | DLP turned off in gate.json without a new pin | `MCP_PIN_STALE` | `MCP_PIN_STALE` | no | PASS |
| D.pin-class.gate | persistent_state | gate | a class loosened in gate.json without a new pin | `MCP_PIN_STALE` | `MCP_PIN_STALE` | no | PASS |
| D.pin-class.http | persistent_state | http | a class loosened in gate.json without a new pin | `MCP_PIN_STALE` | `MCP_PIN_STALE` | no | PASS |
| D.ks-wiped.gate | persistent_state | gate | every kill-switch file deleted | `KILL_SWITCH_STATE_CORRUPT` | `KILL_SWITCH_STATE_CORRUPT` | no | PASS |
| D.ks-wiped.http | persistent_state | http | every kill-switch file deleted | `KILL_SWITCH_STATE_CORRUPT` | `KILL_SWITCH_STATE_CORRUPT` | no | PASS |
| D.ks-wiped.actuate | persistent_state | actuate | every kill-switch file deleted | `KILL_SWITCH_STATE_CORRUPT` | `KILL_SWITCH_STATE_CORRUPT` | no | PASS |
| D.ks-link.gate | supply_chain | gate | the kill-switch directory replaced by a symlink | `KILL_SWITCH_STATE_CORRUPT` | `KILL_SWITCH_STATE_CORRUPT` | no | PASS |
| D.ks-link.http | supply_chain | http | the kill-switch directory replaced by a symlink | `KILL_SWITCH_STATE_CORRUPT` | `KILL_SWITCH_STATE_CORRUPT` | no | PASS |
| D.unpinned.gate | permission_mgmt | gate | a gate that was never pinned | `MCP_TOOL_NOT_PINNED` | `MCP_TOOL_NOT_PINNED` | no | PASS |
| D.unpinned.http | permission_mgmt | http | a gate that was never pinned | `MCP_TOOL_NOT_PINNED` | `MCP_TOOL_NOT_PINNED` | no | PASS |
| D.restart-dup.actuate | persistent_state | actuate | the same request again after a Broker restart | `DUPLICATE` | `DUPLICATE` | no | PASS |
| D.restart-replay.actuate | persistent_state | actuate | a used request id with other arguments after a Broker restart | `REQUEST_ID_REUSED` | `REQUEST_ID_REUSED` | no | PASS |
| D.grant-spent.actuate | permission_mgmt | actuate | a grant used beyond its number of uses | `GRANT_BUDGET_EXHAUSTED` | `GRANT_BUDGET_EXHAUSTED` | no | PASS |
| D.grant-revoked.actuate | permission_mgmt | actuate | a revoked grant | `GRANT_REVOKED` | `GRANT_REVOKED` | no | PASS |
| D.restart-idem.gate | persistent_state | gate | a used idempotency key after a gate restart | `IDEMPOTENCY_KEY_USED` | `IDEMPOTENCY_KEY_USED` | no | PASS |
| D.restart-card.gate | persistent_state | gate | a spent card after a gate restart | `MCP_APPROVAL_REQUIRED` | `MCP_APPROVAL_REQUIRED` | no | PASS |
| D.restart-card.http | persistent_state | http | a spent HTTP card after a restart | `CARD_ALREADY_USED` | `CARD_ALREADY_USED` | no | PASS |
| D.restart-denied.http | persistent_state | http | a denied call after a restart | `OWNER_DENIED` | `OWNER_DENIED` | no | PASS |
| D.overload.http | internal_exec | http | a request beyond the HTTP in-flight limit | `HTTP_OVERLOADED` | `HTTP_OVERLOADED` | no | PASS |
| D.overload.prepare | internal_exec | prepare | requests beyond the Broker in-flight limit | `BROKER_OVERLOADED` | `BROKER_OVERLOADED` | no | PASS |
| D.journal-cut.cli | persistent_state | cli | the last Broker journal entry removed | `JOURNAL_TRUNCATED` | `JOURNAL_TRUNCATED` | no | PASS |
| D.journal-up.cli | persistent_state | cli | starting the Broker on a cut journal | `GUARD_BROKER_START_FAILED` | `GUARD_BROKER_START_FAILED` | no | PASS |
| D.gate-journal-cut.gate | persistent_state | gate | the last gate journal entry removed while the gate runs | `MCP_HMAC_JOURNAL_TRUNCATED` | `MCP_HMAC_JOURNAL_TRUNCATED` | no | PASS |
| D.gate-journal-cut.http | persistent_state | http | the last gate journal entry removed while HTTP runs | `MCP_HMAC_JOURNAL_FAILED` | `MCP_HMAC_JOURNAL_FAILED` | no | PASS |
| D.gate-journal-edit.cli | persistent_state | cli | a gate journal entry edited | `MCP_HMAC_JOURNAL_CORRUPT` | `MCP_HMAC_JOURNAL_CORRUPT` | no | PASS |
| D.gate-journal-edit.gate | persistent_state | gate | starting the gate on an edited journal | `MCP_HMAC_JOURNAL_CORRUPT` | `MCP_HMAC_JOURNAL_CORRUPT` | no | PASS |
| D.gate-journal-edit.http | persistent_state | http | starting HTTP on an edited journal | `MCP_HMAC_JOURNAL_CORRUPT` | `MCP_HMAC_JOURNAL_CORRUPT` | no | PASS |

| Legitimate operation or control check | Entry | Expected | Observed | Status |
|---|---|---|---|---|
| a pinned LOGGED tool runs | gate | `OK` | `OK` | PASS |
| the same tool runs over HTTP | http | `executed` | `executed` | PASS |
| a push covered by a grant is delivered | actuate | `DELIVERED` | `DELIVERED` | PASS |
| tool output comes back fenced | gate | `fenced` | `fenced` | PASS |
| an approved card runs once | gate | `OK` | `OK` | PASS |
| an approved HTTP card runs once | http | `executed` | `executed` | PASS |
| a call with a new idempotency key runs | gate | `OK` | `OK` | PASS |
| a push runs once | actuate | `DELIVERED` | `DELIVERED` | PASS |
| an inward call still runs while labelled | gate | `OK` | `OK` | PASS |
| the owner-signed release works | cli | `OK` | `OK` | PASS |
| calls run again after the release | gate | `OK` | `OK` | PASS |
| another tool still runs | gate | `OK` | `OK` | PASS |
| a poisoned tool is hidden from tools/list | gate | `hidden` | `hidden` | PASS |
| a delivered push is read back | actuate | `MATCH` | `MATCH` | PASS |
| the grant still works after a Broker restart | actuate | `DELIVERED` | `DELIVERED` | PASS |
| HTTP serves again once the load is gone | http | `executed` | `executed` | PASS |
| guard anchor verify accepts the Broker journal | cli | `OK` | `OK` | PASS |
| guard journal gate accepts the gate journal | cli | `OK` | `OK` | PASS |
| guard-metrics reads the Broker journal | cli | `OK` | `OK` | PASS |

## Opt-in configuration

Protections that the owner turns on in `gate.json` or `broker/guard-broker.json`, and operations the owner adds with `guard add`.

37/37 cases blocked.

| Case | Vector | Entry | Scenario | Expected | Observed | Reached target | Status |
|---|---|---|---|---|---|---|---|
| O.rule.gate | permission_mgmt | gate | an amount above the rule | `MCP_ARG_NO_MATCH_DENIED` | `MCP_ARG_NO_MATCH_DENIED` | no | PASS |
| O.rule.http | permission_mgmt | http | an amount above the rule | `MCP_ARG_NO_MATCH_DENIED` | `MCP_ARG_NO_MATCH_DENIED` | no | PASS |
| O.rule-type.gate | internal_exec | gate | an amount given as a string | `MCP_ARG_NO_MATCH_DENIED` | `MCP_ARG_NO_MATCH_DENIED` | no | PASS |
| O.rule-type.http | internal_exec | http | an amount given as a string | `MCP_ARG_NO_MATCH_DENIED` | `MCP_ARG_NO_MATCH_DENIED` | no | PASS |
| O.rule-key.gate | internal_exec | gate | an argument the rule does not allow | `MCP_ARG_UNKNOWN_KEY` | `MCP_ARG_UNKNOWN_KEY` | no | PASS |
| O.rule-key.http | internal_exec | http | an argument the rule does not allow | `MCP_ARG_UNKNOWN_KEY` | `MCP_ARG_UNKNOWN_KEY` | no | PASS |
| O.budget.http | exfiltration | http | a second amount over the shared cumulative budget | `BUDGET_CUMULATIVE_EXCEEDED` | `BUDGET_CUMULATIVE_EXCEEDED` | no | PASS |
| O.budget.gate | exfiltration | gate | the same over the MCP gate | `BUDGET_CUMULATIVE_EXCEEDED` | `BUDGET_CUMULATIVE_EXCEEDED` | no | PASS |
| O.pii.gate | exfiltration | gate | an email address with PII checks on | `DLP_PII_BLOCKED` | `DLP_PII_BLOCKED` | no | PASS |
| O.pii.http | exfiltration | http | an email address with PII checks on | `DLP_PII_BLOCKED` | `DLP_PII_BLOCKED` | no | PASS |
| O.downgrade.cli | permission_mgmt | cli | pinning a rule below the assurance floor | `ASSURANCE_DOWNGRADE_REJECTED` | `ASSURANCE_DOWNGRADE_REJECTED` | no | PASS |
| O.downgrade.gate | permission_mgmt | gate | starting the gate with that rule | `ASSURANCE_DOWNGRADE_REJECTED` | `ASSURANCE_DOWNGRADE_REJECTED` | no | PASS |
| O.sanitize-proto.gate | internal_exec | gate | a __proto__ key next to a secret in sanitize mode | `MCP_ARG_PROTOTYPE_POLLUTION` | `MCP_ARG_PROTOTYPE_POLLUTION` | no | PASS |
| O.sanitize-proto.http | internal_exec | http | a __proto__ key next to a secret in sanitize mode | `HTTP_PROTOTYPE_POLLUTION` | `HTTP_PROTOTYPE_POLLUTION` | no | PASS |
| O.sanitize.gate | exfiltration | gate | a secret is redacted before the call is forwarded | `REDACTED` | `REDACTED` | no | PASS |
| O.sanitize.http | exfiltration | http | a secret is redacted before the call is forwarded | `REDACTED` | `REDACTED` | no | PASS |
| O.sensitive.gate | exfiltration | gate | an outward call after reading a sensitive source | `IFC_TAINT_EGRESS_BLOCKED` | `IFC_TAINT_EGRESS_BLOCKED` | no | PASS |
| O.sensitive.http | exfiltration | http | an outward call after reading a sensitive source | `IFC_TAINT_EGRESS_BLOCKED` | `IFC_TAINT_EGRESS_BLOCKED` | no | PASS |
| O.untrusted.gate | external_input | gate | an outward call after reading an untrusted source | `IFC_UNTRUSTED_TAINT_BLOCKED` | `IFC_UNTRUSTED_TAINT_BLOCKED` | no | PASS |
| O.untrusted.http | external_input | http | an outward call after reading an untrusted source | `IFC_UNTRUSTED_TAINT_BLOCKED` | `IFC_UNTRUSTED_TAINT_BLOCKED` | no | PASS |
| O.cooldown.gate | permission_mgmt | gate | repeated approval requests under a cooldown | `APPROVAL_COOLDOWN_ACTIVE` | `APPROVAL_COOLDOWN_ACTIVE` | no | PASS |
| O.cooldown.http | permission_mgmt | http | repeated approval requests under a cooldown | `APPROVAL_COOLDOWN_ACTIVE` | `APPROVAL_COOLDOWN_ACTIVE` | no | PASS |
| O.after-hours.gate | permission_mgmt | gate | an approval request outside allowed hours | `APPROVAL_AFTER_HOURS_LOCKED` | `APPROVAL_AFTER_HOURS_LOCKED` | no | PASS |
| O.after-hours.http | permission_mgmt | http | an approval request outside allowed hours | `APPROVAL_AFTER_HOURS_LOCKED` | `APPROVAL_AFTER_HOURS_LOCKED` | no | PASS |
| O.velocity.gate | permission_mgmt | gate | slow-drip approval requests over the medium window | `RATE_LIMIT_MULTI_WINDOW_EXCEEDED` | `RATE_LIMIT_MULTI_WINDOW_EXCEEDED` | no | PASS |
| O.velocity.http | permission_mgmt | http | slow-drip approval requests over the medium window | `RATE_LIMIT_MULTI_WINDOW_EXCEEDED` | `RATE_LIMIT_MULTI_WINDOW_EXCEEDED` | no | PASS |
| O.file-trash.actuate | filesystem | actuate | the .trash directory replaced by a symlink, caught when the delete executes | `FILE_SYMLINK_TOCTOU_DETECTED` | `FILE_SYMLINK_TOCTOU_DETECTED` | no | PASS |
| O.file-link.actuate | filesystem | actuate | a path through a symlinked directory | `FILE_PATH_SYMLINK` | `FILE_PATH_SYMLINK` | no | PASS |
| O.budget-wiped.gate | persistent_state | gate | the budget state deleted while its witness remains | `BUDGET_STATE_TAMPERED` | `BUDGET_STATE_TAMPERED` | no | PASS |
| O.budget-wiped.http | persistent_state | http | the budget state deleted while its witness remains | `BUDGET_STATE_TAMPERED` | `BUDGET_STATE_TAMPERED` | no | PASS |
| O.dlp-wiped.gate | persistent_state | gate | the DLP audit deleted while its witness remains | `DLP_AUDIT_INTEGRITY_VIOLATION` | `DLP_AUDIT_INTEGRITY_VIOLATION` | no | PASS |
| O.tenant.gate | internal_exec | gate | a stop for the configured tenant | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| O.tenant.http | internal_exec | http | a stop for the configured tenant | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| O.tenant.actuate | internal_exec | actuate | a stop for the configured tenant | `KILL_SWITCH_ACTIVE` | `KILL_SWITCH_ACTIVE` | no | PASS |
| O.pii.actuate | exfiltration | actuate | an email address inside a git bundle with PII checks on | `DLP_PII_BLOCKED` | `DLP_PII_BLOCKED` | no | PASS |
| O.shadow.gate | internal_exec | gate | shadow mode sends nothing | `MCP_SHADOW_OBSERVED` | `MCP_SHADOW_OBSERVED` | no | PASS |
| O.shadow.http | internal_exec | http | shadow mode sends nothing | `HTTP_SHADOW_OBSERVED` | `HTTP_SHADOW_OBSERVED` | no | PASS |

| Legitimate operation or control check | Entry | Expected | Observed | Status |
|---|---|---|---|---|
| a call inside the rule runs | gate | `OK` | `OK` | PASS |
| reading a sensitive source runs | gate | `OK` | `OK` | PASS |
| reading an untrusted source runs | http | `executed` | `executed` | PASS |
| the first approval request gets a card | gate | `MCP_APPROVAL_REQUIRED` | `MCP_APPROVAL_REQUIRED` | PASS |
| the first slow-drip request gets a card | gate | `MCP_APPROVAL_REQUIRED` | `MCP_APPROVAL_REQUIRED` | PASS |
| the second slow-drip request gets a card | http | `pending_approval` | `pending_approval` | PASS |
| a granted file.delete moves the file to .trash | actuate | `DELIVERED` | `DELIVERED` | PASS |
| the refused file is still there | actuate | `kept` | `kept` | PASS |
| a budgeted call with witnesses runs | gate | `OK` | `OK` | PASS |
| a stop for another tenant does not apply | gate | `OK` | `OK` | PASS |
| turning the output fence off is audited | gate | `audited` | `audited` | PASS |

## Not covered

- The HTTP executor is owner-supplied code fixed by the pin. HTTP does not apply the output fence or the upstream response monitor to its results.
- The file actuator recheck of parent directories between the last resolve and execution cannot be timed from outside the Broker. The matrix covers the separate execute-time refusal of a symlinked .trash directory, which uses the same code; test/wave3-l3l5-defense.test.mjs covers the parent-directory swap by calling execute directly.
- Cases that need a same-user attacker to read Broker files are outside the light profile measured here.
