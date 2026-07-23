# authority-checker-rt

[English](README.md) | [简体中文](README.zh-CN.md)

`authority-checker-rt` is a small C++17 reference monitor for bounded effect-authorization certificates. It independently parses a canonical text certificate, verifies SHA-256 bindings, rebuilds enabled graph reachability, checks required path and forbidden cut witnesses, binds software/policy versions, and persists a strictly increasing sequence.

It has no Python, solver, autonomy framework, cloud, GPU, Docker, WSL, paid API, hardware, or sibling-repository dependency. SHA-256 and the certificate parser are implemented locally using the C++ standard library.

This project is a compact independently checkable assurance boundary, **not** a formal proof checker, certified safety component, hardened secure-storage service, or claim of vehicle/robot certification.

## Build and test on Windows

Prerequisites are CMake 3.16+ and a C++17 compiler (Visual Studio Build Tools, LLVM, or MinGW).

```powershell
git clone <this-repository-url>
Set-Location authority-checker-rt
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

The included positive fixture is self-contained. Locate the executable regardless of the chosen CMake generator and check it:

```powershell
$checker = (Get-ChildItem build -Recurse -Filter authority-checker-rt.exe | Select-Object -First 1).FullName
& $checker `
  --certificate tests/fixtures/vehicle.cert `
  --state vehicle.state `
  --expected-software-version drive-stack-3.2.0 `
  --expected-policy-version 2026.07 `
  --expected-policy-sha256 099a91ca350d5f2c977af6994a9c2ae08d88317c0b1a0c9720b3fec8a9517ece
```

The first decision is one JSON line and exits `0`. Repeating the command with the same state returns `E_REPLAY` and exits `16`.

Processes using the same state path serialize through an adjacent `<state>.lock` file. The exclusive lock is held from replay-state read through certificate decision and durable state replacement, so concurrent checks of one sequence produce one `ALLOW`; later contenders re-read the committed sequence and return `E_REPLAY`. Treat the lock sidecar as part of the protected state location and do not delete or replace it while checker processes may be running.

## What acceptance means

An `ALLOW` decision means all of the following passed:

- exact version-1 LF-only ASCII format and canonical record ordering;
- fixed byte, line, graph, constraint, and witness limits;
- graph SHA-256 and full body SHA-256 recomputation;
- reconstruction of canonical schema-v1 policy JSON from policy identity, versions, nodes, edges, enabled authorities, and constraints, followed by source-policy SHA-256 recomputation;
- equality of that recomputed digest with both the certificate claim and the trusted expected source-policy SHA-256;
- equality with expected software and policy versions;
- a sequence greater than the last accepted state;
- valid references and globally consistent enabled state for shared authorities;
- independently recomputed canonical shortest paths for every required physical effect;
- absence of every forbidden physical-effect path;
- independently recomputed reachable-side and disabled-boundary cut witnesses.

The checker updates replay state only after acceptance, using a uniquely created same-directory temporary file and a platform durability flush before releasing the interprocess lock. The state record has a SHA-256 checksum to fail closed on truncation or accidental modification. Because that checksum is unkeyed, an attacker able to replace the complete state file can also roll it back. The lock prevents races among cooperating checker processes; it does not make storage tamper-proof. Production integration must protect state with suitable authenticated, durable, monotonic storage.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | accepted and state updated |
| 10 | CLI or trusted-binding argument error |
| 11 | certificate I/O error |
| 12 | malformed/noncanonical certificate |
| 13 | configured size/count limit exceeded |
| 14 | digest binding mismatch |
| 15 | graph policy or witness rejection |
| 16 | replay/non-monotonic sequence |
| 17 | software/policy version mismatch |
| 18 | replay-state format, binding, or I/O failure |
| 19 | unexpected internal failure |

Every non-help CLI path emits one deterministic machine-readable decision object. Diagnostics intentionally avoid echoing certificate content.

## Fixed limits

The default boundary accepts at most 256 KiB, 8 KiB per line, 256 nodes, 1,024 edges, 256 required constraints, 256 forbidden constraints, and 256 nodes per path. Tokens are at most 64 restricted ASCII characters. The CLI opens the certificate first and streams through EOF under the byte limit; existing or concurrently appended trailing bytes cannot be hidden behind a prior path-size observation. Callers must still provide an authenticated, immutable handoff rather than mutating an open certificate. Limits are compiled into the library defaults and fail closed. Library callers may override them; declared path counts are still checked against the tokens actually present before any witness token is indexed, including when `max_path_nodes` is `SIZE_MAX`.

See [the certificate format](docs/certificate-format.md) and [architecture/threat model](docs/architecture.md). Licensed under the [MIT License](LICENSE).
