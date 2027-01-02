# Data handling

The package has no telemetry client, analytics endpoint, hosted evidence service or automatic external upload. Running the local demos needs no account or network. When the owner enables a real service, such as GitHub, Slack or Discord, the Broker sends that operation's content to the service. `guard-metrics` output and the `notify` hook stay local unless the owner forwards them.

Journals record operation kinds, targets, agents, decisions, timestamps, results and digests. Approval cards hold the arguments of the requested operation, and the memory write ledger keeps write arguments except in the cases described in [MEMORY-OPS.md](MEMORY-OPS.md). Credentials must never appear in any field. Metadata and fingerprints can still be sensitive or identifying; hashing is not anonymization. The integrator must minimize and validate metadata before submission.

Workspace files remain on disk until the operator removes them: **there is no automatic retention expiration** for journals. Choose a retention period before live use, restrict access and encrypt storage/backups as appropriate. Preserve replay/duplicate-prevention history for the operational lifetime; purge only after stopping the integration and planning a new reviewed lifecycle. Deleting a file to bypass duplicate protection is unsafe.

No automatic support diagnostic upload is included. `guard evidence export` writes a redacted copy of the journals for review. Export only reviewed/redacted metadata with explicit user consent. Remove secrets, host/user identifiers and private paths before sharing. Operator-controlled deletion includes local evidence, exported diagnostics and all backup copies; the package cannot erase third-party copies or guarantee physical media sanitization.

Pilot inquiries are accepted at **immune@orimusu.com**, or through GitHub Discussions once enabled. Please send only contact details and a brief description of your environment. Do not send secrets, credentials or customer data. This technical description is not a completed customer privacy contract.
