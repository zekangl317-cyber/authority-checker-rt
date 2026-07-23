# Changelog

All notable changes follow Keep a Changelog conventions. The project uses semantic versioning.

## Unreleased

- Reject impossible `PATH` token counts before indexing, without `size_t`
  prefix/count arithmetic, even when a library caller sets
  `max_path_nodes` to `SIZE_MAX`.
- Cover the maximum representable path count through the public checker API
  and require byte-identical deterministic rejection decisions.
- Reconstruct and hash complete canonical schema-v1 policy semantics before comparing the certificate claim with the deployment-trusted policy digest.
- Stream the already-open certificate through EOF under the byte limit, rejecting trailing and oversized input without a path-size/read race.
- Add adversarial semantic-stripping and complete-read regressions, including the cross-language analyzer/checker bridge.
- Validate certificate tokens with an explicit ASCII predicate independent of process locale, matching the policy producer's grammar.

## [0.1.0] - 2026-07-23

### Added

- Dependency-free C++17 canonical certificate checker.
- Local SHA-256, graph/path/cut recomputation, and trusted digest/version binding.
- Strictly increasing persistent sequence monitor with checked canonical state.
- Fixed parser/graph/witness limits and deterministic JSON decisions/exit codes.
- CMake/CTest positive, tamper, replay, version, limit, malformed, forbidden, and witness tests.
