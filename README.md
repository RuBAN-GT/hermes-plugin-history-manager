# Hermes History Manager

`hermes-plugin-history-manager` is a native [Hermes Agent](https://github.com/NousResearch/hermes-agent) plugin that creates a private, read-only, analysis-ready archive of session history.

It is designed for Hermes deployments whose history is held in SQLite, including Holographic-backed setups, and for JSONL transcripts. The plugin never modifies the source database, Hermes memory, or a running session.

## Problem

Hermes session history can exist in several layers: SQLite state, JSONL
transcripts, semantic search, and derived memory. Semantic search is useful for
retrieval but is not a complete inventory: a session absent from one query may
still exist. The same logical session can also be collected from SQLite and
JSONL, or from a different container mount path.

Without an inventory, it is not possible to state which primary transcripts
exist, whether they were duplicated during collection, or which records still
need factual review. This plugin addresses the inventory problem. It does not
infer that external notes, summaries, or indexes are complete.

## How it works

History Manager reads supported sources read-only, normalizes messages into
primary JSONL transcripts, and identifies a logical session by
`profile + session_id`. It maintains a durable SQLite manifest with separate
export and review states:

- `review_status`: `new` or `reviewed`.
- `export_status`: `complete`, `partial`, or `blocked`.

An updated transcript resets its review status to `new`. The factual review
queue contains only session metadata, source location, timestamps, message
count, and these states. A human or separate agent can then review the cited
primary transcript against any external target without claiming unavailable
sessions were reviewed.

## What it creates

```text
archive/
  manifest.sqlite              # inventory, export/review state, and chunks
  sessions/<archive-id>.jsonl  # normalized, redacted primary transcripts
  notes/<archive-id>/0001.md   # deterministic analysis chunks
  openviking/...               # optional portable import bundle
```

The JSONL transcripts are the primary archive. Markdown notes are reproducible derived artifacts. `manifest.sqlite` is the inventory and content-hash authority for incremental exports.

## Install

Install directly from a GitHub repository after publishing it:

```bash
hermes plugins install RuBAN-GT/hermes-plugin-history-manager --enable --force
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

# Optional OpenViking direct sync configuration.
HISTORY_MANAGER_OPENVIKING_URL=http://127.0.0.1:1933
HISTORY_MANAGER_OPENVIKING_API_KEY=replace-with-a-secret-managed-by-your-runtime
# Defaults to viking://resources/hermes-history.
HISTORY_MANAGER_OPENVIKING_ROOT_URI=viking://resources/hermes-history
```

When `HISTORY_MANAGER_ARCHIVE` is unset, `$HERMES_HOME` is required and the
archive defaults to `$HERMES_HOME/plugin-data/history-manager/archive`. This
makes the default archive profile-scoped: profiles with isolated `HERMES_HOME`
directories do not share history artifacts. Set an explicit archive path only
when intentionally sharing or centralizing data.

Keep the archive outside a public Git repository. The API key is used only for
the authenticated OpenViking sync command; it is never written to the archive,
manifest, command output, or logs.

### Container deployments

Run the plugin in the same container and profile context as Hermes. The SQLite
input path and archive path must be paths visible inside that container. Mount
the source database read-only and the archive directory read-write. Environment
variables supplied by the container runtime are sufficient; secrets are neither
read nor persisted by this plugin.

### Source and redaction safety

History Manager accepts session-history SQLite databases and directories of
session JSONL files only. It refuses filenames that indicate `.env`, `auth.json`,
credential pools, PEM files, or private keys. Do not point it at a secret store,
authentication database, or key directory.

Conversation content can still contain pasted credentials. Before writing JSONL,
Markdown, or an OpenViking bundle, the plugin redacts common JSON/YAML and
environment assignments, Bearer and Basic authorization headers, URI credentials,
PEM private-key blocks, and common key prefixes. This is a safety net rather
than a secret scanner; inspect artifacts before sharing them.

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

### Export an entire profile

When a Hermes profile provides both a session SQLite database and JSONL
transcripts, export both sources into the same archive with the same stable
profile identifier. The manifest merges records with the same
`profile + session_id` identity.

```text
# Primary database source.
history-manager export --input "$HERMES_HOME/state.db" --profile <profile-id>

# Transcript source. This complements SQLite; it is not a separate archive.
history-manager export --source jsonl --input "$HERMES_HOME/sessions" \
  --profile <profile-id>
```

Only use session-history sources. Never use authentication files, credential
pools, memory stores, response stores, or secret directories as input.

Logical identity is `profile + session_id`, not an absolute source path or
collector type. The same session exported from SQLite or JSONL, or from a
different container mount path, updates one archive record rather than creating
a duplicate.

SQLite export streams sessions in database order and does not load the full
corpus into memory. Limits protect the process from unexpectedly large data:

```text
history-manager export --input /private/path/to/history.db \
  --max-message-chars 1000000 --max-session-messages 100000 \
  --max-total-bytes 1000000000
```

The command reports `partial_sessions` when an individual message or session
limit is reached and `blocked_sessions` when the total-byte limit stops the
export. Such exports are not complete; the CLI exits nonzero and the manifest
records `partial` or `blocked` status. Lower limits may be appropriate for a
constrained container.

### Produce analysis artifacts

```text
# Split all archived transcripts without model calls.
history-manager chunk --archive /private/archive --max-messages 40 --max-chars 12000

# Copy chunk documents into an OpenViking import directory.
history-manager bundle --archive /private/archive

# Directly upsert redacted chunks into OpenViking.
history-manager sync-openviking --archive /private/archive

# Or run SQLite export, JSONL export, chunking, and OpenViking sync in order.
history-manager sync-all --profile main

history-manager report --archive /private/archive

# Print the factual records that need review.
history-manager queue --archive /private/archive

# Mark one complete logical session after an external factual review.
history-manager review --archive /private/archive --profile main \
  --session-id <session-id> --status reviewed
```

Chunking is deterministic and regenerates the complete `notes/` tree, so old chunks cannot remain after an updated export. The `bundle` action makes no network requests; import `archive/openviking/` through the mechanism appropriate to your OpenViking deployment.

`review` rejects `partial` and `blocked` sessions because they lack a complete
primary transcript. Re-export them successfully before marking them reviewed.

## Memory and OpenViking

Hermes memory is derived context, not an authoritative session transcript. History Manager archives source messages first, allowing memory entries, summaries, external note systems, and semantic indexes to reference stable session and chunk identifiers later.

OpenViking is useful as a semantic retrieval index for generated chunks. It is
not used as the export inventory: a vector index cannot prove that all source
sessions were exported. The manifest remains the coverage authority.

`sync-openviking` uses OpenViking's documented `POST /api/v1/content/write`
endpoint with `Authorization: Bearer <key>`. It writes only generated redacted
Markdown chunks to deterministic URIs below
`viking://resources/hermes-history/<profile>/<archive-id>/`. The default root
can be changed with `HISTORY_MANAGER_OPENVIKING_ROOT_URI` or `--root-uri`.

For the separate bundle or direct-sync commands, run chunking first:

```text
history-manager chunk
history-manager bundle
# Or: history-manager sync-openviking
# `sync-all` runs its own chunking step.
```

For a standard Hermes profile, `sync-all --profile <profile-id>` uses
`$HERMES_HOME/state.db` and `$HERMES_HOME/sessions`. Override either source
with `--input` or `--sessions-input` when a deployment stores history elsewhere.

The bundle contains no credentials and makes no network requests. Direct sync
stores the last OpenViking URL, target URI, and content hash in `manifest.sqlite`.
An unchanged chunk is skipped; a changed chunk is replaced. The first sync also
falls back from `create` to `replace` if the deterministic target already exists.

## Development

```bash
python3 -m unittest discover -s tests -v
ruff check .
ruff format --check .
```

## License

[MIT](LICENSE)
