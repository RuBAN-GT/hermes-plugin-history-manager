"""Read-only session export and deterministic analysis artifacts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ARCHIVE_SCHEMA_VERSION = 1
REDACTED = "[REDACTED]"
_SECRET_PATTERNS = (
    re.compile(
        r"(?im)(\b(?:api[_-]?key|token|password|secret|access[_-]?token|refresh[_-]?token)\b\s*[:=]\s*)([^\s'\"`]+)"
    ),
    re.compile(r"(?im)(authorization\s*:\s*bearer\s+)([^\s]+)"),
    re.compile(r"\b(?:sk|rk)-[A-Za-z0-9_-]{6,}\b"),
)
_COLUMN_CANDIDATES = {
    "session": ("session_id", "conversation_id", "thread_id"),
    "role": ("role", "message_role", "author_role"),
    "content": ("content", "text", "message", "body"),
    "message_id": ("id", "message_id", "uuid"),
    "timestamp": ("timestamp", "created_at", "created", "time"),
}


class CommandError(ValueError):
    """An error that is safe to display through a Hermes command."""


@dataclass(frozen=True)
class SQLiteLayout:
    table: str
    session: str
    role: str
    content: str
    message_id: str | None = None
    timestamp: str | None = None


def redact_text(value: str) -> str:
    """Remove common credential forms before any artifact is written."""
    result = value
    result = _SECRET_PATTERNS[0].sub(r"\1" + REDACTED, result)
    result = _SECRET_PATTERNS[1].sub(r"\1" + REDACTED, result)
    return _SECRET_PATTERNS[2].sub(REDACTED, result)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _archive_id(source: str, session_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", session_id).strip(".-") or "session"
    return f"{safe[:80]}-{_digest(f'{source}:{session_id}')[:12]}"


def _normalise(
    row: dict[str, Any], *, source: str, profile: str, session_id: str, sequence: int
) -> dict[str, Any]:
    content = row.get(
        "content", row.get("text", row.get("message", row.get("body", "")))
    )
    if not isinstance(content, str):
        content = json.dumps(content, ensure_ascii=False, sort_keys=True)
    return {
        "schema_version": ARCHIVE_SCHEMA_VERSION,
        "source": source,
        "profile": profile,
        "session_id": session_id,
        "message_id": str(row.get("message_id") or row.get("id") or sequence),
        "timestamp": row.get("timestamp", row.get("created_at", row.get("time"))),
        "role": str(row.get("role") or "unknown"),
        "content": redact_text(content),
    }


def _setup_manifest(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS sessions (
            archive_id TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            profile TEXT NOT NULL,
            session_id TEXT NOT NULL,
            source_path TEXT NOT NULL,
            message_count INTEGER NOT NULL,
            transcript_hash TEXT NOT NULL,
            first_timestamp TEXT,
            last_timestamp TEXT,
            exported_at TEXT NOT NULL,
            UNIQUE(source, profile, session_id)
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS chunks (
            chunk_id TEXT PRIMARY KEY,
            archive_id TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            message_count INTEGER NOT NULL,
            content_hash TEXT NOT NULL,
            output_path TEXT NOT NULL,
            UNIQUE(archive_id, chunk_index)
        )
        """
    )
    connection.commit()
    return connection


def inspect_sqlite(path: Path) -> dict[str, list[str]]:
    """Return the user-visible schema needed to configure an unknown SQLite source."""
    if not path.is_file():
        raise CommandError(f"SQLite database does not exist: {path}")
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        return {
            table[0]: [
                column[1]
                for column in connection.execute(
                    f"PRAGMA table_info({_quote(table[0])})"
                )
            ]
            for table in tables
        }
    finally:
        connection.close()


def _discover_layout(path: Path) -> SQLiteLayout:
    schema = inspect_sqlite(path)
    for table, columns_list in schema.items():
        columns = set(columns_list)
        found = {
            name: next((item for item in choices if item in columns), None)
            for name, choices in _COLUMN_CANDIDATES.items()
        }
        if found["session"] and found["role"] and found["content"]:
            return SQLiteLayout(
                table=table,
                session=found["session"],
                role=found["role"],
                content=found["content"],
                message_id=found["message_id"],
                timestamp=found["timestamp"],
            )
    raise CommandError(
        "Could not discover session, role, and content columns. Run inspect and "
        "supply --table, --session-column, --role-column, and --content-column."
    )


def _write_session(
    connection: sqlite3.Connection,
    *,
    archive_dir: Path,
    source: str,
    profile: str,
    session_id: str,
    source_path: Path,
    rows: list[dict[str, Any]],
) -> bool:
    archive_id = _archive_id(f"{source}:{profile}", session_id)
    transcript = "\n".join(
        json.dumps(row, ensure_ascii=False, sort_keys=True) for row in rows
    ) + ("\n" if rows else "")
    transcript_hash = _digest(transcript)
    existing = connection.execute(
        "SELECT transcript_hash FROM sessions WHERE archive_id = ?", (archive_id,)
    ).fetchone()
    if existing and existing[0] == transcript_hash:
        return False
    output = archive_dir / "sessions" / f"{archive_id}.jsonl"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(transcript, encoding="utf-8")
    timestamps = [str(row["timestamp"]) for row in rows if row["timestamp"] is not None]
    connection.execute(
        """
        INSERT INTO sessions(
            archive_id, source, profile, session_id, source_path, message_count,
            transcript_hash, first_timestamp, last_timestamp, exported_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(archive_id) DO UPDATE SET
            profile=excluded.profile, source_path=excluded.source_path,
            message_count=excluded.message_count,
            transcript_hash=excluded.transcript_hash,
            first_timestamp=excluded.first_timestamp,
            last_timestamp=excluded.last_timestamp,
            exported_at=excluded.exported_at
        """,
        (
            archive_id,
            source,
            profile,
            session_id,
            str(source_path),
            len(rows),
            transcript_hash,
            min(timestamps) if timestamps else None,
            max(timestamps) if timestamps else None,
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    connection.execute("DELETE FROM chunks WHERE archive_id = ?", (archive_id,))
    return True


def export_jsonl(*, input_dir: Path, archive_dir: Path, profile: str) -> dict[str, int]:
    if not input_dir.is_dir():
        raise CommandError(f"JSONL directory does not exist: {input_dir}")
    archive_dir.mkdir(parents=True, exist_ok=True)
    manifest = _setup_manifest(archive_dir / "manifest.sqlite")
    source_name = f"jsonl:{_digest(str(input_dir.resolve()))[:12]}"
    exported = unchanged = 0
    try:
        for path in sorted(input_dir.rglob("*.jsonl")):
            rows = []
            for sequence, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1
            ):
                if not line.strip():
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError as error:
                    raise CommandError(
                        f"Invalid JSONL in {path} line {sequence}: {error.msg}"
                    ) from error
                if isinstance(value, dict):
                    rows.append(
                        _normalise(
                            value,
                            source=source_name,
                            profile=profile,
                            session_id=path.stem,
                            sequence=sequence,
                        )
                    )
            changed = _write_session(
                manifest,
                archive_dir=archive_dir,
                source=source_name,
                profile=profile,
                session_id=path.stem,
                source_path=path,
                rows=rows,
            )
            exported += int(changed)
            unchanged += int(not changed)
        manifest.commit()
    finally:
        manifest.close()
    return {"exported_sessions": exported, "unchanged_sessions": unchanged}


def export_sqlite(
    *,
    input_db: Path,
    archive_dir: Path,
    profile: str,
    layout: SQLiteLayout | None = None,
) -> dict[str, int]:
    if not input_db.is_file():
        raise CommandError(f"SQLite database does not exist: {input_db}")
    layout = layout or _discover_layout(input_db)
    source_name = f"sqlite:{_digest(str(input_db.resolve()))[:12]}"
    source = sqlite3.connect(f"file:{input_db}?mode=ro", uri=True)
    grouped: dict[str, list[dict[str, Any]]] = {}
    selected = [
        layout.session,
        layout.role,
        layout.content,
        layout.message_id,
        layout.timestamp,
    ]
    aliases = ("session_id", "role", "content", "message_id", "timestamp")
    expression = ", ".join(
        f"{_quote(column)} AS {_quote(alias)}" if column else f"NULL AS {_quote(alias)}"
        for column, alias in zip(selected, aliases)
    )
    try:
        for sequence, row in enumerate(
            source.execute(
                f"SELECT {expression} FROM {_quote(layout.table)} ORDER BY rowid"
            ),
            1,
        ):
            raw = dict(zip(aliases, row))
            session_id = str(raw["session_id"])
            grouped.setdefault(session_id, []).append(
                _normalise(
                    raw,
                    source=source_name,
                    profile=profile,
                    session_id=session_id,
                    sequence=sequence,
                )
            )
    finally:
        source.close()
    archive_dir.mkdir(parents=True, exist_ok=True)
    manifest = _setup_manifest(archive_dir / "manifest.sqlite")
    exported = unchanged = 0
    try:
        for session_id, rows in sorted(grouped.items()):
            changed = _write_session(
                manifest,
                archive_dir=archive_dir,
                source=source_name,
                profile=profile,
                session_id=session_id,
                source_path=input_db,
                rows=rows,
            )
            exported += int(changed)
            unchanged += int(not changed)
        manifest.commit()
    finally:
        manifest.close()
    return {"exported_sessions": exported, "unchanged_sessions": unchanged}


def _read_transcript(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _chunks(
    rows: Iterable[dict[str, Any]], max_messages: int, max_chars: int
) -> list[list[dict[str, Any]]]:
    output: list[list[dict[str, Any]]] = []
    current: list[dict[str, Any]] = []
    current_chars = 0
    for row in rows:
        chars = len(row["content"])
        if current and (
            len(current) >= max_messages or current_chars + chars > max_chars
        ):
            output.append(current)
            current, current_chars = [], 0
        current.append(row)
        current_chars += chars
    if current:
        output.append(current)
    return output


def create_chunks(
    *, archive_dir: Path, max_messages: int = 40, max_chars: int = 12000
) -> dict[str, int]:
    if max_messages < 1 or max_chars < 1:
        raise CommandError("Chunk limits must be positive integers.")
    manifest = _setup_manifest(archive_dir / "manifest.sqlite")
    notes_dir = archive_dir / "notes"
    if notes_dir.exists():
        shutil.rmtree(notes_dir)
    count = 0
    try:
        sessions = manifest.execute(
            "SELECT archive_id FROM sessions ORDER BY archive_id"
        ).fetchall()
        for (archive_id,) in sessions:
            rows = _read_transcript(archive_dir / "sessions" / f"{archive_id}.jsonl")
            for index, group in enumerate(_chunks(rows, max_messages, max_chars), 1):
                chunk_id = f"{archive_id}-{index:04d}"
                body = [f"# Hermes session {group[0]['session_id']}", ""]
                for row in group:
                    timestamp = row.get("timestamp") or "unknown-time"
                    body.extend(
                        [
                            f"## {timestamp} | {row['role']}",
                            "",
                            row["content"],
                            "",
                        ]
                    )
                text = "\n".join(body)
                output = notes_dir / archive_id / f"{index:04d}.md"
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text(text, encoding="utf-8")
                manifest.execute(
                    "INSERT INTO chunks("
                    "chunk_id, archive_id, chunk_index, message_count, content_hash, "
                    "output_path) VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(chunk_id) DO UPDATE SET "
                    "message_count=excluded.message_count, "
                    "content_hash=excluded.content_hash, "
                    "output_path=excluded.output_path",
                    (
                        chunk_id,
                        archive_id,
                        index,
                        len(group),
                        _digest(text),
                        str(output),
                    ),
                )
                count += 1
        manifest.commit()
    finally:
        manifest.close()
    return {"chunks": count}


def create_openviking_bundle(*, archive_dir: Path) -> dict[str, int]:
    notes = archive_dir / "notes"
    if not notes.is_dir():
        raise CommandError("No note chunks exist. Run chunk before bundle.")
    target = archive_dir / "openviking"
    target.mkdir(parents=True, exist_ok=True)
    documents = 0
    for note in sorted(notes.rglob("*.md")):
        relative = note.relative_to(notes)
        output = target / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(note.read_text(encoding="utf-8"), encoding="utf-8")
        documents += 1
    return {"documents": documents}


def archive_report(archive_dir: Path) -> dict[str, int]:
    manifest = _setup_manifest(archive_dir / "manifest.sqlite")
    try:
        return {
            "sessions": manifest.execute("SELECT COUNT(*) FROM sessions").fetchone()[0],
            "chunks": manifest.execute("SELECT COUNT(*) FROM chunks").fetchone()[0],
        }
    finally:
        manifest.close()


class HistoryManager:
    """Shared command implementation for Hermes CLI and gateway transports."""

    def __init__(self, environment: dict[str, str] | None = None) -> None:
        self._environment = environment if environment is not None else os.environ

    def execute(self, raw_args: str) -> str:
        try:
            tokens = shlex.split(raw_args)
        except ValueError as error:
            raise CommandError(f"Invalid command arguments: {error}") from error
        if tokens and tokens[0] in {"history-manager", "history_manager"}:
            tokens.pop(0)
        if not tokens or tokens[0] in {"help", "--help", "-h"}:
            return self.usage()
        command = tokens.pop(0)
        options = self._options(tokens)
        archive = Path(
            options.get("archive")
            or self._environment.get("HISTORY_MANAGER_ARCHIVE")
            or self._default_archive()
        )
        if command == "inspect":
            input_path = self._input_path(options)
            return json.dumps(inspect_sqlite(input_path), indent=2, sort_keys=True)
        if command == "export":
            input_path = self._input_path(options)
            profile = options.get("profile", "default")
            source = options.get("source", "sqlite")
            if source == "jsonl":
                result = export_jsonl(
                    input_dir=input_path, archive_dir=archive, profile=profile
                )
            elif source == "sqlite":
                result = export_sqlite(
                    input_db=input_path,
                    archive_dir=archive,
                    profile=profile,
                    layout=self._layout(options),
                )
            else:
                raise CommandError("Source must be sqlite or jsonl.")
        elif command == "chunk":
            result = create_chunks(
                archive_dir=archive,
                max_messages=int(options.get("max-messages", "40")),
                max_chars=int(options.get("max-chars", "12000")),
            )
        elif command == "bundle":
            result = create_openviking_bundle(archive_dir=archive)
        elif command == "report":
            result = archive_report(archive)
        else:
            raise CommandError(f"Unknown action: {command}.\n{self.usage()}")
        return json.dumps(result, sort_keys=True)

    def _default_archive(self) -> Path:
        home = self._environment.get("HERMES_HOME")
        if not home:
            raise CommandError(
                "Set HERMES_HOME or specify --archive / HISTORY_MANAGER_ARCHIVE."
            )
        return Path(home) / "plugin-data" / "history-manager" / "archive"

    def _input_path(self, options: dict[str, str]) -> Path:
        value = options.get("input") or self._environment.get("HISTORY_MANAGER_INPUT")
        if not value:
            raise CommandError("Specify --input PATH or set HISTORY_MANAGER_INPUT.")
        return Path(value)

    @staticmethod
    def _options(tokens: list[str]) -> dict[str, str]:
        options: dict[str, str] = {}
        while tokens:
            token = tokens.pop(0)
            if not token.startswith("--"):
                raise CommandError(f"Unexpected argument: {token}")
            if not tokens:
                raise CommandError(f"Missing value for {token}.")
            options[token[2:]] = tokens.pop(0)
        return options

    @staticmethod
    def _layout(options: dict[str, str]) -> SQLiteLayout | None:
        fields = ("table", "session-column", "role-column", "content-column")
        if not any(field in options for field in fields):
            return None
        missing = [field for field in fields if field not in options]
        if missing:
            raise CommandError(
                "Explicit SQLite mapping requires "
                + ", ".join(f"--{field}" for field in fields)
                + "."
            )
        return SQLiteLayout(
            table=options["table"],
            session=options["session-column"],
            role=options["role-column"],
            content=options["content-column"],
            message_id=options.get("id-column"),
            timestamp=options.get("timestamp-column"),
        )

    @staticmethod
    def usage() -> str:
        return (
            "Usage: history-manager inspect --input <db>\n"
            "       history-manager export --input <path> "
            "[--source sqlite|jsonl] [--archive <path>] [--profile <name>]\n"
            "       history-manager chunk [--archive <path>] "
            "[--max-messages <n>] [--max-chars <n>]\n"
            "       history-manager bundle [--archive <path>]\n"
            "       history-manager report [--archive <path>]"
        )
