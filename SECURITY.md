# Security policy

Report suspected vulnerabilities privately to the repository maintainers. Include the checker version, compiler/platform, certificate or minimal byte sequence, trusted bindings, prior state, observed JSON/exit code, and expected fail-closed result.

High-interest issues include parser differentials, locale-dependent or non-ASCII tokens, SHA-256 mistakes, witness/reachability discrepancies, limit bypasses, replay-state corruption, unexpected state updates after denial, and diagnostics leaking untrusted content. This demonstration has no guaranteed response SLA.

The state checksum is not a MAC and does not stop whole-file rollback. The adjacent lock file serializes cooperating checker processes, but it does not defend against an actor that can delete or replace state or lock files. The CLI reads one already-open certificate handle through EOF, but certificate producers must still publish an immutable authenticated object rather than modifying it concurrently. Deployments must protect checker provenance, trusted binding values, certificate delivery, the lock sidecar, and monotonic state using controls appropriate to their threat model. The project is not a certified safety or security product.
