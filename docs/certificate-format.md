# Canonical certificate format version 1

The format is printable ASCII with one LF (`0A`) after every record, including `END`. CRLF, tabs, blank records, extra records, leading/trailing spaces, and repeated spaces are rejected. Tokens are 1-64 characters, begin alphanumerically, and then use only alphanumerics, `.`, `_`, `:`, or `-`. Hashes are exactly 64 lowercase hexadecimal characters. Decimal integers have no leading zero unless the value is zero.

The record grammar, in order, is:

```text
AUTHZ-CERTIFICATE 1
POLICY-ID <token>
SOFTWARE-VERSION <token>
POLICY-VERSION <token>
SEQUENCE <1..INT64_MAX>
POLICY-SHA256 <hex>
GRAPH-SHA256 <hex>
NODE-COUNT <n>
NODE <id> <subject|service|effect> <-|effect-token>       # repeated n
EDGE-COUNT <m>
EDGE <from> <to> <authority> <0|1>                        # repeated m
REQUIRED-COUNT <r>
REQUIRED <source> <effect>                                # repeated r
FORBIDDEN-COUNT <f>
FORBIDDEN <source> <effect>                               # repeated f
PATH-COUNT <r>
PATH <source> <effect> <node-count> <nodes...> <authority-count> <authorities...>
CUT-COUNT <f>
CUT <source> <effect> <reachable-count> <nodes...> <boundary-count> <edge-indices...>
BODY-SHA256 <hex>
END
```

Nodes sort by ID. Edges sort by `(from, to, authority)`. Required/forbidden records sort by `(source, effect)`, and witnesses follow corresponding constraint order. Reachable nodes and boundary indices sort strictly. Every edge carrying the same authority must use the same enabled bit.

`GRAPH-SHA256` covers canonical bytes from `NODE-COUNT` through the final `FORBIDDEN` record, each with LF. `BODY-SHA256` covers bytes from `AUTHZ-CERTIFICATE` through the final `CUT` record, each with LF. For certificate format 1, the checker reconstructs the exact canonical schema-v1 policy JSON represented by the policy identity, software/policy versions, nodes, edges, distinct enabled authorities, and required/forbidden constraints. It hashes those bytes and requires the result to equal both `POLICY-SHA256` and the trusted command-line value. Graph/body hashes are consistency checks and cannot authorize altered semantics by themselves.

A path has one fewer authority than nodes. Before indexing witness tokens, the checker requires the declared node count to fit the remaining `PATH` record and the declared authority count to equal both the remaining token count and `node-count - 1`; this check remains valid for caller-configured limits as large as `SIZE_MAX`. The checker recomputes the shortest path using breadth-first traversal, sorting outgoing edges by `(target, authority)`, and demands exact witness equality. A cut lists every enabled-reachable node from the forbidden source and every disabled edge crossing from that set to its complement by zero-based index in the sorted edge table.

Any incompatible change requires a new format version. The checker currently rejects every version other than `1`.
