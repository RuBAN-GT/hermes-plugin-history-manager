# Hermes History Manager

`hermes-plugin-history-manager` is a native [Hermes Agent](https://github.com/NousResearch/hermes-agent) plugin that creates a private, read-only, analysis-ready archive of session history.

It is designed for Hermes deployments whose history is held in SQLite, including Holographic-backed setups, and for JSONL transcripts. The plugin never modifies the source database, Hermes memory, or a running session.

## What it creates

```text
archive/
  manifest.sqlite              # exported sessions and generated chunks
  sessions/<archive-id>.jsonl  # normalized, redacted primary transcripts
  notes/<archive-id>/0001.md   # deterministic analysis chunks
  openviking/...               # optional portable import bundle
```

The JSONL transcripts are the primary archive. Markdown notes are reproducible derived artifacts. `manifest.sqlite` is the inventory and content-hash authority for incremental exports.

## Install

Install directly from a GitHub repository after publishing it:

```bash
hermes plugins install OWNER/hermes-plugin-history-manager --enable --force
```

For local development:

```bash
pip install .
```

Restart the Hermes CLI or gateway after installation.

## Configuration

The command takes explicit paths, which is preferable for one-off exports. For
scheduled jobs, expose the following environment variables in the environment
that starts Hermes. A `.env` file must be loaded by that service manager or
profile setup; this plugin deliberately does not parse arbitrary `.env` files.

```dotenv
# SQLite database file or directory containing JSONL transcripts.
HISTORY_MANAGER_INPUT=/private/path/to/history.db

# Private output location. Defaults to $HERMES_HOME/plugin-data/history-manager/archive.
HISTORY_MANAGER_ARCHIVE=/private/path/to/hermes-history-archive
```

When `HISTORY_MANAGER_ARCHIVE` is unset, `$HERMES_HOME` is required and the
archive defaults to `$HERMES_HOME/plugin-data/history-manager/archive`. This
makes the default archive profile-scoped: profiles with isolated `HERMES_HOME`
directories do not share history artifacts. Set an explicit archive path only
when intentionally sharing or centralizing data.

Keep the archive outside a public Git repository. No OpenViking key is needed
for the initial bundle workflow because the plugin does not guess a
deployment-specific OpenViking HTTP API.

### Container deployments

Run the plugin in the same container and profile context as Hermes. The SQLite
input path and archive path must be paths visible inside that container. Mount
the source database read-only and the archive directory read-write. Environment
variables supplied by the container runtime are sufficient; secrets are neither
read nor persisted by this plugin.

## Commands

The same actions are available through the CLI and a Hermes slash command:

```text
hermes history-manager <action> [options]
/history-manager <action> [options]
```

### Inspect a SQLite schema

Start here for a Holographic database whose schema is not known:

```text
history-manager inspect --input /private/path/to/history.db
```

The command opens SQLite with `mode=ro` and prints tables with their columns. Automatic discovery supports common session/message layouts. If discovery cannot identify a table, provide an explicit mapping:

```text
history-manager export --input /private/path/to/history.db --source sqlite \
  --table messages --session-column conversation_id --role-column author_role \
  --content-column body --id-column id --timestamp-column created_at
```

### Export history

```text
# SQLite is the default source.
history-manager export --input /private/path/to/history.db --archive /private/archive --profile main

# Import a directory of one-session-per-file JSONL transcripts.
history-manager export --source jsonl --input /private/path/to/sessions --archive /private/archive --profile main
```

An unchanged normalized transcript is not rewritten. Common API-key, bearer-token, password, and token assignment patterns are redacted before the archive is written. Redaction is a safety belt, not a guarantee: inspect an export before sharing it.

### Produce analysis artifacts

```text
# Split all archived transcripts without model calls.
history-manager chunk --archive /private/archive --max-messages 40 --max-chars 12000

# Copy chunk documents into an OpenViking import directory.
history-manager bundle --archive /private/archive

history-manager report --archive /private/archive
```

Chunking is deterministic and regenerates the complete `notes/` tree, so old chunks cannot remain after an updated export. The `bundle` action makes no network requests; import `archive/openviking/` through the mechanism appropriate to your OpenViking deployment.

## Memory and OpenViking

Hermes memory is derived context, not an authoritative session transcript. History Manager archives source messages first, allowing memory entries, summaries, external note systems, and semantic indexes to reference stable session and chunk identifiers later.

OpenViking is useful as a semantic retrieval index for generated chunks. It is not used as the export inventory: a vector index cannot prove that all source sessions were exported. Direct OpenViking synchronization is intentionally not included until its deployment-specific endpoint, authentication, collection, and idempotency semantics are configured.

## Development

```bash
python3 -m unittest discover -s tests -v
ruff check .
ruff format --check .
```

## License

[MIT](LICENSE)
