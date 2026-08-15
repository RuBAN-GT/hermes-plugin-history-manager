# Engineering Instructions

## Scope

- Keep this plugin generic. Do not add user-specific workflows, storage paths,
  deployments, note systems, or profile names to source code or documentation.
- The current Hermes profile is defined by the process environment. Use
  `$HERMES_HOME` for default plugin-owned data and never infer another profile.
- In containers, use only paths and environment variables available inside the
  Hermes container.

## Design

- Apply KISS and DRY. Keep transport-independent behavior in `core.py` and use
  `plugin.py` only as a Hermes adapter.
- Preserve read-only access to source history. SQLite inputs must use
  `mode=ro`; no command may modify Hermes sessions, memory, or source data.
- Treat normalized JSONL as the primary artifact. Markdown chunks and external
  index bundles are reproducible derived artifacts.
- Do not introduce runtime dependencies without a concrete compatibility or
  security need.

## Security

- Never log, test, document, or commit real credentials, personal archive data,
  database copies, or environment files.
- Redact before writing any derived artifact. Do not claim that pattern-based
  redaction detects every possible secret.
- Do not implement a remote sync integration by guessing endpoint, auth, or
  idempotency semantics.

## Quality

Before committing, run:

```bash
python3 -m unittest discover -s tests -v
ruff check .
ruff format --check .
```

Use Conventional Commits. Prefer concise imperative subjects, for example
`feat: export SQLite session history` or `fix: preserve profile archive IDs`.
