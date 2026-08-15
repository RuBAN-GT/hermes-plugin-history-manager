"""Read-only session export and deterministic analysis artifacts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import shutil
import sqlite3
import tempfile
import urllib.error
import urllib.request
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

ARCHIVE_SCHEMA_VERSION = 2
REDACTED = "[REDACTED]"
DEFAULT_MAX_MESSAGE_CHARS = 1_000_000
DEFAULT_MAX_SESSION_MESSAGES = 100_000
DEFAULT_MAX_TOTAL_BYTES = 1_000_000_000
_SECRET_NAME_PARTS = (
    ".env",
    "auth.json",
    "credential",
    "private_key",
    "private-key",
    "id_rsa",
)
_SECRET_KEY = (
    r"(?:api[_-]?key|token|password|secret|access[_-]?token|refresh[_-]?token)"
)
_SECRET_PATTERNS = (
    re.compile(
        rf"(?ims)(?P<prefix>(?:[\"']{_SECRET_KEY}[\"']|\b{_SECRET_KEY}\b)\s*[:=]\s*)"
        r"(?P<value>\".*?\"|'.*?'|[^\r\n,}\s]+)"
    ),
    re.compile(r"(?im)(authorization\s*:\s*(?:bearer|basic)\s+)([^\s]+)"),
    re.compile(
        r"(?is)-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----"
    ),
    re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@"),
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


@dataclass(frozen=True)
class ExportLimits:
    max_message_chars: int = DEFAULT_MAX_MESSAGE_CHARS
    max_session_messages: int = DEFAULT_MAX_SESSION_MESSAGES
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES

    def __post_init__(self) -> None:
        for name, value in vars(self).items():
            if value < 1:
                raise CommandError(
                    f"{name.replace('_', '-')} must be a positive integer."
                )


class _SessionWriter:
    """Write one normalized session without retaining its transcript in memory."""

    def __init__(self, directory: Path, session_id: str) -> None:
        handle = tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=directory, prefix=".session-", delete=False
        )
        self.path = Path(handle.name)
        self.handle: TextIO = handle
        self.session_id = session_id
        self.hash = hashlib.sha256()
        self.message_count = 0
        self.first_timestamp: str | None = None
        self.last_timestamp: str | None = None
        self.status = "complete"

    def append(self, row: dict[str, Any]) -> int:
        encoded = json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n"
        self.handle.write(encoded)
        data = encoded.encode("utf-8")
        self.hash.update(data)
        self.message_count += 1
        timestamp = row.get("timestamp")
        if timestamp is not None:
            value = str(timestamp)
            self.first_timestamp = min(self.first_timestamp or value, value)
            self.last_timestamp = max(self.last_timestamp or value, value)
        return len(data)

    def close(self) -> None:
        self.handle.close()

    def discard(self) -> None:
        self.close()
        self.path.unlink(missing_ok=True)


def redact_text(value: str) -> str:
    """Remove common credential forms before any artifact is written."""

    def redact_assignment(match: re.Match[str]) -> str:
        secret = match.group("value")
        if secret[:1] in {"'", '"'}:
            return match.group("prefix") + secret[0] + REDACTED + secret[0]
        return match.group("prefix") + REDACTED

    result = _SECRET_PATTERNS[0].sub(redact_assignment, value)
    result = _SECRET_PATTERNS[1].sub(r"\1" + REDACTED, result)
    result = _SECRET_PATTERNS[2].sub(REDACTED, result)
    result = _SECRET_PATTERNS[3].sub(r"\1" + REDACTED + "@", result)
    return _SECRET_PATTERNS[4].sub(REDACTED, result)


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _quote(identifier: str) -> str:
    return '"' + identifier.replace('"', '""') + '"'


def _archive_id(profile: str, session_id: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_.-]+", "-", session_id).strip(".-") or "session"
    return f"{safe[:80]}-{_digest(f'{profile}:{session_id}')[:12]}"


def _assert_safe_source(path: Path) -> None:
    name = path.name.lower()
    if any(part in name for part in _SECRET_NAME_PARTS) or name.endswith(
        (".pem", ".key")
    ):
        raise CommandError(
            f"Refusing to read a secret file as a history source: {path.name}"
        )


def _normalise(
    row: dict[str, Any],
    *,
    profile: str,
    session_id: str,
    sequence: int,
    limits: ExportLimits,
) -> tuple[dict[str, Any], bool]:
    content = row.get(
        "content", row.get("text", row.get("message", row.get("body", "")))
    )
    if not isinstance(content, str):
        content = json.dumps(content, ensure_ascii=False, sort_keys=True)
    content = redact_text(content)
    partial = len(content) > limits.max_message_chars
    if partial:
        content = (
            content[: limits.max_message_chars]
            + "\n[TRUNCATED: message exceeded max-message-chars]"
        )
    return (
        {
            "schema_version": ARCHIVE_SCHEMA_VERSION,
            "profile": profile,
            "session_id": session_id,
            "message_id": str(row.get("message_id") or row.get("id") or sequence),
            "timestamp": row.get("timestamp", row.get("created_at", row.get("time"))),
            "role": str(row.get("role") or "unknown"),
            "content": content,
        },
        partial,
    )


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
            export_status TEXT NOT NULL DEFAULT 'complete',
            review_status TEXT NOT NULL DEFAULT 'new',
            UNIQUE(profile, session_id)
        )
        """
    )
    columns = {row[1] for row in connection.execute("PRAGMA table_info(sessions)")}
    if "export_status" not in columns:
        connection.execute(
            "ALTER TABLE sessions ADD COLUMN export_status "
            "TEXT NOT NULL DEFAULT 'complete'"
        )
    if "review_status" not in columns:
        connection.execute(
            "ALTER TABLE sessions ADD COLUMN review_status TEXT NOT NULL DEFAULT 'new'"
        )
    unique_indexes = connection.execute("PRAGMA index_list(sessions)").fetchall()
    has_logical_identity = any(
        index[2]
        and [
            column[2]
            for column in connection.execute(f"PRAGMA index_info({_quote(index[1])})")
        ]
        == ["profile", "session_id"]
        for index in unique_indexes
    )
    if not has_logical_identity:
        _migrate_manifest_identity(connection)
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS chunks (
            chunk_id TEXT PRIMARY KEY,
            archive_id TEXT NOT NULL,
            chunk_index INTEGER NOT NULL,
            message_count INTEGER NOT NULL,
            content_hash TEXT NOT NULL,
            output_path TEXT NOT NULL,
            openviking_url TEXT,
            openviking_uri TEXT,
            openviking_hash TEXT,
            UNIQUE(archive_id, chunk_index)
        )
        """
    )
    chunk_columns = {row[1] for row in connection.execute("PRAGMA table_info(chunks)")}
    for column in ("openviking_url", "openviking_uri", "openviking_hash"):
        if column not in chunk_columns:
            connection.execute(f"ALTER TABLE chunks ADD COLUMN {_quote(column)} TEXT")
    connection.commit()
    return connection


def _migrate_manifest_identity(connection: sqlite3.Connection) -> None:
    """Replace the pre-v2 collector-scoped key without losing latest sessions."""
    connection.execute("ALTER TABLE sessions RENAME TO sessions_v1")
    connection.execute(
        """
        CREATE TABLE sessions (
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
            export_status TEXT NOT NULL DEFAULT 'complete',
            review_status TEXT NOT NULL DEFAULT 'new',
            UNIQUE(profile, session_id)
        )
        """
    )
    connection.execute(
        """
        INSERT INTO sessions
        SELECT archive_id, source, profile, session_id, source_path, message_count,
               transcript_hash, first_timestamp, last_timestamp, exported_at,
               export_status, review_status
        FROM sessions_v1
        ORDER BY exported_at
        ON CONFLICT(profile, session_id) DO UPDATE SET
            archive_id=excluded.archive_id, source=excluded.source,
            source_path=excluded.source_path, message_count=excluded.message_count,
            transcript_hash=excluded.transcript_hash,
            first_timestamp=excluded.first_timestamp,
            last_timestamp=excluded.last_timestamp, exported_at=excluded.exported_at,
            export_status=excluded.export_status,
            review_status=excluded.review_status
        """
    )
    connection.execute("DROP TABLE sessions_v1")
    connection.execute("DELETE FROM chunks")


def inspect_sqlite(path: Path) -> dict[str, list[str]]:
    """Return schema data needed to configure an unknown SQLite source."""
    _assert_safe_source(path)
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
    for table, columns_list in inspect_sqlite(path).items():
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


def _store_session(
    connection: sqlite3.Connection,
    *,
    archive_dir: Path,
    source: str,
    profile: str,
    source_path: Path,
    writer: _SessionWriter,
) -> bool:
    writer.close()
    archive_id = _archive_id(profile, writer.session_id)
    transcript_hash = writer.hash.hexdigest()
    existing = connection.execute(
        "SELECT transcript_hash, export_status, review_status FROM sessions "
        "WHERE profile = ? AND session_id = ?",
        (profile, writer.session_id),
    ).fetchone()
    unchanged = existing is not None and existing[:2] == (
        transcript_hash,
        writer.status,
    )
    review_status = existing[2] if unchanged else "new"
    output = archive_dir / "sessions" / f"{archive_id}.jsonl"
    output.parent.mkdir(parents=True, exist_ok=True)
    if unchanged:
        writer.path.unlink(missing_ok=True)
    else:
        os.replace(writer.path, output)
    connection.execute(
        """
        INSERT INTO sessions(
            archive_id, source, profile, session_id, source_path, message_count,
            transcript_hash, first_timestamp, last_timestamp, exported_at,
            export_status, review_status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(profile, session_id) DO UPDATE SET
            archive_id=excluded.archive_id, source=excluded.source,
            source_path=excluded.source_path, message_count=excluded.message_count,
            transcript_hash=excluded.transcript_hash,
            first_timestamp=excluded.first_timestamp,
            last_timestamp=excluded.last_timestamp, exported_at=excluded.exported_at,
            export_status=excluded.export_status,
            review_status=excluded.review_status
        """,
        (
            archive_id,
            source,
            profile,
            writer.session_id,
            str(source_path),
            writer.message_count,
            transcript_hash,
            writer.first_timestamp,
            writer.last_timestamp,
            datetime.now(timezone.utc).isoformat(),
            writer.status,
            review_status,
        ),
    )
    if not unchanged:
        connection.execute("DELETE FROM chunks WHERE archive_id = ?", (archive_id,))
    return not unchanged


def _result(
    exported: int, unchanged: int, partial: int, blocked: int
) -> dict[str, int]:
    return {
        "exported_sessions": exported,
        "unchanged_sessions": unchanged,
        "partial_sessions": partial,
        "blocked_sessions": blocked,
    }


def _append_row(
    writer: _SessionWriter,
    row: dict[str, Any],
    *,
    profile: str,
    sequence: int,
    limits: ExportLimits,
    total_bytes: int,
) -> tuple[int, bool]:
    if writer.message_count >= limits.max_session_messages:
        writer.status = "partial"
        return total_bytes, False
    normalised, partial = _normalise(
        row,
        profile=profile,
        session_id=writer.session_id,
        sequence=sequence,
        limits=limits,
    )
    encoded_size = (
        len(json.dumps(normalised, ensure_ascii=False, sort_keys=True).encode("utf-8"))
        + 1
    )
    if total_bytes + encoded_size > limits.max_total_bytes:
        writer.status = "blocked"
        return total_bytes, True
    if partial:
        writer.status = "partial"
    return total_bytes + writer.append(normalised), False


def export_jsonl(
    *,
    input_dir: Path,
    archive_dir: Path,
    profile: str,
    limits: ExportLimits = ExportLimits(),
) -> dict[str, int]:
    _assert_safe_source(input_dir)
    if not input_dir.is_dir():
        raise CommandError(f"JSONL directory does not exist: {input_dir}")
    archive_dir.mkdir(parents=True, exist_ok=True)
    manifest = _setup_manifest(archive_dir / "manifest.sqlite")
    exported = unchanged = partial = blocked = total_bytes = 0
    try:
        for path in sorted(input_dir.rglob("*.jsonl")):
            _assert_safe_source(path)
            writer = _SessionWriter(archive_dir, path.stem)
            try:
                with path.open(encoding="utf-8") as handle:
                    for sequence, line in enumerate(handle, 1):
                        if not line.strip():
                            continue
                        try:
                            value = json.loads(line)
                        except json.JSONDecodeError as error:
                            raise CommandError(
                                f"Invalid JSONL in {path} line {sequence}: {error.msg}"
                            ) from error
                        if isinstance(value, dict):
                            total_bytes, reached_total = _append_row(
                                writer,
                                value,
                                profile=profile,
                                sequence=sequence,
                                limits=limits,
                                total_bytes=total_bytes,
                            )
                            if reached_total:
                                blocked = 1
                                break
                changed = _store_session(
                    manifest,
                    archive_dir=archive_dir,
                    source="jsonl",
                    profile=profile,
                    source_path=path,
                    writer=writer,
                )
                exported += int(changed)
                unchanged += int(not changed)
                partial += int(writer.status == "partial")
                if blocked:
                    break
            except Exception:
                writer.discard()
                raise
        manifest.commit()
    finally:
        manifest.close()
    return _result(exported, unchanged, partial, blocked)


def export_sqlite(
    *,
    input_db: Path,
    archive_dir: Path,
    profile: str,
    layout: SQLiteLayout | None = None,
    limits: ExportLimits = ExportLimits(),
) -> dict[str, int]:
    _assert_safe_source(input_db)
    if not input_db.is_file():
        raise CommandError(f"SQLite database does not exist: {input_db}")
    layout = layout or _discover_layout(input_db)
    source = sqlite3.connect(f"file:{input_db}?mode=ro", uri=True)
    archive_dir.mkdir(parents=True, exist_ok=True)
    manifest = _setup_manifest(archive_dir / "manifest.sqlite")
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
    order = [_quote(layout.session)]
    if layout.timestamp:
        order.append(_quote(layout.timestamp))
    elif layout.message_id:
        order.append(_quote(layout.message_id))
    order.append("rowid")
    exported = unchanged = partial = blocked = total_bytes = 0
    writer: _SessionWriter | None = None
    try:
        cursor = source.execute(
            f"SELECT {expression} FROM {_quote(layout.table)} "
            f"ORDER BY {', '.join(order)}"
        )
        for sequence, row in enumerate(cursor, 1):
            raw = dict(zip(aliases, row))
            session_id = str(raw["session_id"])
            if writer is None or writer.session_id != session_id:
                if writer is not None:
                    changed = _store_session(
                        manifest,
                        archive_dir=archive_dir,
                        source="sqlite",
                        profile=profile,
                        source_path=input_db,
                        writer=writer,
                    )
                    exported += int(changed)
                    unchanged += int(not changed)
                    partial += int(writer.status == "partial")
                writer = _SessionWriter(archive_dir, session_id)
            total_bytes, reached_total = _append_row(
                writer,
                raw,
                profile=profile,
                sequence=sequence,
                limits=limits,
                total_bytes=total_bytes,
            )
            if reached_total:
                blocked = 1
                break
        if writer is not None:
            changed = _store_session(
                manifest,
                archive_dir=archive_dir,
                source="sqlite",
                profile=profile,
                source_path=input_db,
                writer=writer,
            )
            exported += int(changed)
            unchanged += int(not changed)
            partial += int(writer.status == "partial")
        manifest.commit()
    except Exception:
        if writer is not None and not writer.handle.closed:
            writer.discard()
        raise
    finally:
        source.close()
        manifest.close()
    return _result(exported, unchanged, partial, blocked)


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
                        [f"## {timestamp} | {row['role']}", "", row["content"], ""]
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


class OpenVikingClient:
    """Minimal client for OpenViking's documented content-write API."""

    def __init__(self, url: str, api_key: str, timeout: float = 30.0) -> None:
        self._url = url.rstrip("/")
        self._api_key = api_key
        self._timeout = timeout

    def write(self, uri: str, content: str, mode: str) -> None:
        payload = json.dumps(
            {"uri": uri, "content": content, "mode": mode, "wait": False}
        ).encode("utf-8")
        request = urllib.request.Request(
            f"{self._url}/api/v1/content/write",
            data=payload,
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as error:
            if error.code == 409:
                raise FileExistsError from error
            raise CommandError(
                f"OpenViking request failed with HTTP {error.code}."
            ) from error
        except (OSError, json.JSONDecodeError) as error:
            raise CommandError("OpenViking request failed.") from error
        if not isinstance(body, dict) or body.get("status") != "ok":
            raise CommandError("OpenViking rejected the content write.")


def _viking_root(value: str) -> str:
    root = value.rstrip("/")
    if not root.startswith("viking://resources/") or ".." in root.split("/"):
        raise CommandError("OpenViking root must be below viking://resources/.")
    return root


def _viking_segment(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", value):
        raise CommandError("Profile must use safe characters for OpenViking sync.")
    return value


def sync_openviking(
    *,
    archive_dir: Path,
    url: str,
    api_key: str,
    root_uri: str = "viking://resources/hermes-history",
    client: OpenVikingClient | None = None,
) -> dict[str, int]:
    """Upsert redacted chunks through OpenViking's authenticated write API."""
    if not url.startswith(("http://", "https://")):
        raise CommandError("OpenViking URL must start with http:// or https://.")
    if not api_key:
        raise CommandError("OpenViking API key must not be empty.")
    root = _viking_root(root_uri)
    client = client or OpenVikingClient(url, api_key)
    manifest = _setup_manifest(archive_dir / "manifest.sqlite")
    created = updated = skipped = 0
    try:
        rows = manifest.execute(
            """
            SELECT chunks.chunk_id, chunks.content_hash, chunks.output_path,
                   chunks.openviking_url, chunks.openviking_uri,
                   chunks.openviking_hash, sessions.profile, chunks.archive_id,
                   chunks.chunk_index
            FROM chunks JOIN sessions ON chunks.archive_id = sessions.archive_id
            ORDER BY sessions.profile, chunks.archive_id, chunks.chunk_index
            """
        ).fetchall()
        for row in rows:
            (
                chunk_id,
                content_hash,
                output_path,
                previous_url,
                previous_uri,
                previous_hash,
            ) = row[:6]
            profile, archive_id, chunk_index = row[6:]
            uri = (
                f"{root}/{_viking_segment(profile)}/{archive_id}/"
                f"{int(chunk_index):04d}.md"
            )
            if (
                previous_url == url
                and previous_uri == uri
                and previous_hash == content_hash
            ):
                skipped += 1
                continue
            path = Path(output_path)
            if not path.is_file():
                raise CommandError(f"Missing generated chunk: {path}")
            content = path.read_text(encoding="utf-8")
            mode = "replace" if previous_uri == uri else "create"
            try:
                client.write(uri, content, mode)
            except FileExistsError:
                client.write(uri, content, "replace")
                mode = "replace"
            manifest.execute(
                "UPDATE chunks SET openviking_url = ?, openviking_uri = ?, "
                "openviking_hash = ? WHERE chunk_id = ?",
                (url, uri, content_hash, chunk_id),
            )
            if mode == "create":
                created += 1
            else:
                updated += 1
        manifest.commit()
    finally:
        manifest.close()
    return {"created": created, "updated": updated, "skipped": skipped}


def archive_report(archive_dir: Path) -> dict[str, int]:
    manifest = _setup_manifest(archive_dir / "manifest.sqlite")
    try:
        export_statuses = dict(
            manifest.execute(
                "SELECT export_status, COUNT(*) FROM sessions GROUP BY export_status"
            )
        )
        review_statuses = dict(
            manifest.execute(
                "SELECT review_status, COUNT(*) FROM sessions GROUP BY review_status"
            )
        )
        return {
            "sessions": sum(export_statuses.values()),
            "chunks": manifest.execute("SELECT COUNT(*) FROM chunks").fetchone()[0],
            "new_sessions": review_statuses.get("new", 0),
            "reviewed_sessions": review_statuses.get("reviewed", 0),
            "partial_sessions": export_statuses.get("partial", 0),
            "blocked_sessions": export_statuses.get("blocked", 0),
        }
    finally:
        manifest.close()


def review_queue(archive_dir: Path) -> dict[str, list[dict[str, Any]]]:
    """List factual primary-source records that still require review."""
    manifest = _setup_manifest(archive_dir / "manifest.sqlite")
    try:
        rows = manifest.execute(
            """
            SELECT archive_id, profile, session_id, source_path, message_count,
                   first_timestamp, last_timestamp, review_status, export_status
            FROM sessions
            WHERE review_status = 'new' OR export_status != 'complete'
            ORDER BY first_timestamp, session_id
            """
        ).fetchall()
        sessions = []
        for row in rows:
            status = row[8] if row[8] != "complete" else row[7]
            sessions.append(
                {
                    "archive_id": row[0],
                    "profile": row[1],
                    "session_id": row[2],
                    "source_path": row[3],
                    "message_count": row[4],
                    "first_timestamp": row[5],
                    "last_timestamp": row[6],
                    "review_status": row[7],
                    "export_status": row[8],
                    "status": status,
                }
            )
        return {"sessions": sessions}
    finally:
        manifest.close()


def set_review_status(
    *, archive_dir: Path, profile: str, session_id: str, status: str
) -> None:
    if status not in {"new", "reviewed"}:
        raise CommandError("Review status must be new or reviewed.")
    manifest = _setup_manifest(archive_dir / "manifest.sqlite")
    try:
        row = manifest.execute(
            "SELECT export_status FROM sessions WHERE profile = ? AND session_id = ?",
            (profile, session_id),
        ).fetchone()
        if row is None:
            raise CommandError(
                f"No exported session named {session_id!r} in {profile!r}."
            )
        if status == "reviewed" and row[0] != "complete":
            raise CommandError("Partial or blocked sessions cannot be marked reviewed.")
        manifest.execute(
            "UPDATE sessions SET review_status = ? "
            "WHERE profile = ? AND session_id = ?",
            (status, profile, session_id),
        )
        manifest.commit()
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
            return json.dumps(inspect_sqlite(self._input_path(options)), indent=2)
        if command == "export":
            result = self._export(options, archive)
        elif command == "chunk":
            result = create_chunks(
                archive_dir=archive,
                max_messages=self._positive_option(options, "max-messages", 40),
                max_chars=self._positive_option(options, "max-chars", 12000),
            )
        elif command == "bundle":
            result = create_openviking_bundle(archive_dir=archive)
        elif command == "report":
            result = archive_report(archive)
        elif command == "queue":
            result = review_queue(archive)
        elif command == "review":
            session_id = options.get("session-id")
            if not session_id:
                raise CommandError(
                    "Usage: review --session-id <id> [--status new|reviewed]"
                )
            status = options.get("status", "reviewed")
            set_review_status(
                archive_dir=archive,
                profile=options.get("profile", "default"),
                session_id=session_id,
                status=status,
            )
            result = {"session_id": session_id, "review_status": status}
        elif command == "sync-openviking":
            result = self._sync_openviking(options, archive)
        elif command == "sync-all":
            result = self._sync_all(options, archive)
        else:
            raise CommandError(f"Unknown action: {command}.\n{self.usage()}")
        return json.dumps(result, sort_keys=True)

    def _export(self, options: dict[str, str], archive: Path) -> dict[str, int]:
        input_path = self._input_path(options)
        profile = options.get("profile", "default")
        source = options.get("source", "sqlite")
        limits = self._limits(options)
        if source == "jsonl":
            return export_jsonl(
                input_dir=input_path,
                archive_dir=archive,
                profile=profile,
                limits=limits,
            )
        if source == "sqlite":
            return export_sqlite(
                input_db=input_path,
                archive_dir=archive,
                profile=profile,
                layout=self._layout(options),
                limits=limits,
            )
        raise CommandError("Source must be sqlite or jsonl.")

    def _limits(self, options: dict[str, str]) -> ExportLimits:
        return ExportLimits(
            max_message_chars=self._positive_option(
                options, "max-message-chars", DEFAULT_MAX_MESSAGE_CHARS
            ),
            max_session_messages=self._positive_option(
                options, "max-session-messages", DEFAULT_MAX_SESSION_MESSAGES
            ),
            max_total_bytes=self._positive_option(
                options, "max-total-bytes", DEFAULT_MAX_TOTAL_BYTES
            ),
        )

    def _sync_openviking(
        self, options: dict[str, str], archive: Path
    ) -> dict[str, int]:
        url = options.get("url") or self._environment.get(
            "HISTORY_MANAGER_OPENVIKING_URL"
        )
        api_key = self._environment.get("HISTORY_MANAGER_OPENVIKING_API_KEY")
        if not url:
            raise CommandError("Set HISTORY_MANAGER_OPENVIKING_URL or specify --url.")
        if not api_key:
            raise CommandError("Set HISTORY_MANAGER_OPENVIKING_API_KEY.")
        return sync_openviking(
            archive_dir=archive,
            url=url,
            api_key=api_key,
            root_uri=options.get("root-uri")
            or self._environment.get("HISTORY_MANAGER_OPENVIKING_ROOT_URI")
            or "viking://resources/hermes-history",
        )

    def _sync_all(self, options: dict[str, str], archive: Path) -> dict[str, Any]:
        home = self._hermes_home()
        profile = options.get("profile", "default")
        limits = self._limits(options)
        sqlite_input = Path(
            options.get("input")
            or self._environment.get("HISTORY_MANAGER_INPUT")
            or home / "state.db"
        )
        sessions_input = Path(
            options.get("sessions-input")
            or self._environment.get("HISTORY_MANAGER_SESSIONS_INPUT")
            or home / "sessions"
        )
        sqlite_result = export_sqlite(
            input_db=sqlite_input,
            archive_dir=archive,
            profile=profile,
            layout=self._layout(options),
            limits=limits,
        )
        jsonl_result = export_jsonl(
            input_dir=sessions_input,
            archive_dir=archive,
            profile=profile,
            limits=limits,
        )
        chunks = create_chunks(
            archive_dir=archive,
            max_messages=self._positive_option(options, "max-messages", 40),
            max_chars=self._positive_option(options, "max-chars", 12000),
        )
        openviking = self._sync_openviking(options, archive)
        return {
            "sqlite": sqlite_result,
            "jsonl": jsonl_result,
            "chunks": chunks,
            "openviking": openviking,
            "partial_sessions": (
                sqlite_result["partial_sessions"] + jsonl_result["partial_sessions"]
            ),
            "blocked_sessions": (
                sqlite_result["blocked_sessions"] + jsonl_result["blocked_sessions"]
            ),
        }

    def _default_archive(self) -> Path:
        return self._hermes_home() / "plugin-data" / "history-manager" / "archive"

    def _hermes_home(self) -> Path:
        home = self._environment.get("HERMES_HOME")
        if not home:
            raise CommandError("Set HERMES_HOME or specify HISTORY_MANAGER_ARCHIVE.")
        return Path(home)

    def _input_path(self, options: dict[str, str]) -> Path:
        value = options.get("input") or self._environment.get("HISTORY_MANAGER_INPUT")
        if not value:
            raise CommandError("Specify --input PATH or set HISTORY_MANAGER_INPUT.")
        return Path(value)

    @staticmethod
    def _positive_option(options: dict[str, str], name: str, default: int) -> int:
        value = options.get(name)
        if value is None:
            return default
        try:
            number = int(value)
        except ValueError as error:
            raise CommandError(f"--{name} must be a positive integer.") from error
        if number < 1:
            raise CommandError(f"--{name} must be a positive integer.")
        return number

    @staticmethod
    def _options(tokens: list[str]) -> dict[str, str]:
        options: dict[str, str] = {}
        while tokens:
            token = tokens.pop(0)
            if not token.startswith("--"):
                raise CommandError(f"Unexpected argument: {token}")
            if token in options:
                raise CommandError(f"Option specified more than once: {token}.")
            if not tokens or tokens[0].startswith("--"):
                raise CommandError(f"Missing value for {token}.")
            options[token[2:]] = tokens.pop(0)
        return options

    @staticmethod
    def _layout(options: dict[str, str]) -> SQLiteLayout | None:
        fields = ("table", "session-column", "role-column", "content-column")
        if not any(field in options for field in fields):
            return None
        if any(field not in options for field in fields):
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
            "       history-manager report [--archive <path>]\n"
            "       history-manager queue [--archive <path>]\n"
            "       history-manager review --session-id <id> "
            "[--status new|reviewed] [--profile <name>] [--archive <path>]"
            "\n       history-manager sync-openviking [--url <url>] "
            "[--root-uri <viking-uri>] [--archive <path>]"
            "\n       history-manager sync-all --profile <name> [--input <state-db>] "
            "[--sessions-input <sessions-dir>] [--archive <path>]"
        )
