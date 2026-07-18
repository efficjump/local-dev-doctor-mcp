# Architecture

- `DiagnosisStore` persists versioned, secret-free profiles, plans, evidence, and issues atomically.
- `ProfileDiscovery` derives candidate commands and dependency nodes from current project files.
- `PreflightRunner` performs non-command host checks and records explicit pass/fail/unknown results.
- `ProbeRunner` enforces one-time approvals, direct argv execution, timeout, output, and path bounds.
- `FailureAnalyzer` validates host-model conclusions against known check and evidence IDs.
- `reporting.py` writes an external evidence matrix and runbook.
- `server.py` exposes stdio and loopback Streamable HTTP transports.
