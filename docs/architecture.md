# Architecture and threat model

The implementation separates pure checking from stateful command handling.

- `checker.cpp` performs bounded lexical parsing, canonical ordering checks, graph/body digest verification, canonical schema-v1 policy reconstruction and digest recomputation, graph reference validation, breadth-first reachability, canonical witness comparison, deployment binding, and sequence comparison. It has no filesystem access.
- `sha256.cpp` is a small local SHA-256 implementation used for certificate and state checksums.
- `state.cpp` parses a fixed replay-state format inside an exclusive interprocess transaction. A stable adjacent lock file is locked with `LockFileEx` on Windows or `flock` on POSIX before state is read. Accepted state is written to an exclusively created unique same-directory temporary file, flushed, atomically replaced, and made durable with `MOVEFILE_WRITE_THROUGH` on Windows or a parent-directory `fsync` on POSIX before the lock is released.
- `main.cpp` requires all trusted bindings and a state path, holds the state transaction across state read, opens and streams the complete bounded certificate through EOF, performs pure checking, and updates state only after `ALLOW`.

## Trusted inputs

The deployment supplies the expected software version, policy version, and normalized source-policy SHA-256. The checker independently reconstructs and hashes the certificate's complete schema-v1 policy semantics before comparing that result with the deployment digest. The deployment must authenticate those values and the checker binary. The physical-effect graph in the trusted policy must faithfully represent the runtime system; the checker cannot discover calls or effects omitted from that policy itself.

## Untrusted inputs

The certificate is fully untrusted. Existing replay state is treated as untrusted for syntax and checksum purposes, but the design assumes the environment prevents whole-file rollback and protects the adjacent lock file from deletion or replacement while checker processes run. Certificate delivery must be immutable while an invocation reads its already-open handle. Malformed, oversized, noncanonical, self-hash-mismatched, policy-semantics-mismatched, semantically unsafe, replayed, or incorrectly bound input is denied. Locking serializes cooperating processes that resolve to the same lock file; it is not an authentication or anti-rollback mechanism.

## Deliberate exclusions

The checker does not parse JSON, invoke Python, solve least-authority optimization, authenticate signatures, inspect vehicle/robot binaries, enforce operating-system capabilities, or provide tamper-resistant monotonic storage. There is no claim of formal verification or regulatory certification. A production assurance case would need independent review, fuzzing, hardened state/provenance, process isolation, integration tests against actual enforcement points, and relevant safety/security lifecycle evidence.
