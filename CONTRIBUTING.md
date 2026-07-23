# Contributing

Keep the runtime C++17-standard-library-only and independently buildable. Parser changes must remain bounded, fail closed, and preserve exact canonical behavior. Do not add a Python runtime, solver, autonomy stack, network service, or sibling-repository dependency.

Before submitting a change:

```powershell
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

Add separate positive and negative tests for parser, digest, graph, witness, binding, replay, and limit changes. Format-incompatible changes require a new certificate version and fixtures. Treat compiler warnings and nondeterministic output as defects.

