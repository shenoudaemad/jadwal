# changelog

## 1.0.0 — 2026-12-30

First release.

- `info`, `types`, `methods`, `refs`, `pinvoke`, `strings`, `find`, all with `--json`.
- CLI metadata reader: PE and COR20 headers, metadata root and streams, schema-driven table addressing, #Strings/#US/#Blob/#GUID heaps, type definitions with their method and field ranges, assembly identity with public key token, assembly references, P/Invoke entries.
- `verify.py`: 2,027 types, 14,531 methods, 5,117 fields, 2,499 user strings, 5 identities, 5 reference sets and 20 P/Invoke entries identical to dnfile 0.18.0 across five NuGet assemblies.
