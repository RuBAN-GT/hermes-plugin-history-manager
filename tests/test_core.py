from __future__ import annotations

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hermes_history_manager.core import (
    CommandError,
    ExportLimits,
    HistoryManager,
    OpenVikingClient,
    SQLiteLayout,
    create_chunks,
    create_openviking_bundle,
    export_jsonl,
    export_sqlite,
    inspect_sqlite,
    redact_text,
    review_queue,
    set_review_status,
    sync_openviking,
)
from hermes_history_manager.plugin import _cli_handler, command_handler


class HistoryArchiveTests(unittest.TestCase):
    def _create_messages_db(self, path: Path, rows: list[tuple]) -> None:
        database = sqlite3.connect(path)
        database.execute(
            "CREATE TABLE messages (id INTEGER, session_id TEXT, role TEXT, "
            "content TEXT, created_at TEXT)"
        )
        database.executemany("INSERT INTO messages VALUES (?, ?, ?, ?, ?)", rows)
        database.commit()
        database.close()

    def test_sqlite_export_is_read_only_redacted_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "history.db"
            self._create_messages_db(
                source,
                [
                    (
                        1,
                        "s-1",
                        "user",
                        "token=not-a-real-token",
                        "2026-01-01T00:00:00Z",
                    ),
                    (2, "s-1", "assistant", "safe response", "2026-01-01T00:01:00Z"),
                ],
            )
            archive = root / "archive"

            first = export_sqlite(input_db=source, archive_dir=archive, profile="main")
            second = export_sqlite(input_db=source, archive_dir=archive, profile="main")

            self.assertEqual(first, self._result(exported=1))
            self.assertEqual(second, self._result(unchanged=1))
            transcript = next((archive / "sessions").glob("*.jsonl")).read_text(
                encoding="utf-8"
            )
            self.assertIn("[REDACTED]", transcript)
            self.assertNotIn("not-a-real-token", transcript)
            database = sqlite3.connect(source)
            self.assertEqual(
                database.execute("SELECT COUNT(*) FROM messages").fetchone()[0], 2
            )
            database.close()

    def test_explicit_sqlite_layout_supports_unknown_column_names(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "history.db"
            database = sqlite3.connect(source)
            database.execute(
                "CREATE TABLE ledger (turn TEXT, speaker TEXT, payload TEXT)"
            )
            database.execute("INSERT INTO ledger VALUES ('thread-a', 'user', 'hello')")
            database.commit()
            database.close()

            result = export_sqlite(
                input_db=source,
                archive_dir=root / "archive",
                profile="main",
                layout=SQLiteLayout("ledger", "turn", "speaker", "payload"),
            )

            self.assertEqual(result, self._result(exported=1))
            self.assertEqual(
                inspect_sqlite(source)["ledger"], ["turn", "speaker", "payload"]
            )

    def test_redaction_never_leaks_to_any_artifact(self) -> None:
        cases = {
            "json-token-value": '{"token": "json-token-value"}',
            "quoted-key-value": '"api_key": "quoted-key-value"',
            "basic-credential": "Authorization: Basic basic-credential",
            "url-password": "postgresql://app:url-password@example.test/app",
            "pem-private-material": (
                "-----BEGIN PRIVATE KEY-----\npem-private-material\n"
                "-----END PRIVATE KEY-----"
            ),
            "multiline-env-value": 'API_KEY="multiline-env-value\nsecond-line"',
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            input_dir = root / "sessions"
            input_dir.mkdir()
            (input_dir / "session.jsonl").write_text(
                "\n".join(
                    json.dumps({"role": "user", "content": text})
                    for text in cases.values()
                )
                + "\n",
                encoding="utf-8",
            )
            archive = root / "archive"

            self.assertEqual(
                export_jsonl(input_dir=input_dir, archive_dir=archive, profile="main"),
                self._result(exported=1),
            )
            create_chunks(archive_dir=archive)
            create_openviking_bundle(archive_dir=archive)
            artifact_text = "\n".join(
                path.read_text(encoding="utf-8")
                for directory in ("sessions", "notes", "openviking")
                for path in (archive / directory).rglob("*")
                if path.is_file()
            )
            for secret in cases:
                self.assertNotIn(secret, artifact_text)
            self.assertGreaterEqual(artifact_text.count("[REDACTED]"), len(cases))

    def test_secret_files_are_not_accepted_as_history_sources(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            secret_source = root / "credentials.jsonl"
            secret_source.write_text('{"content": "ignored"}\n', encoding="utf-8")

            with self.assertRaisesRegex(CommandError, "secret file"):
                export_jsonl(
                    input_dir=secret_source,
                    archive_dir=root / "archive",
                    profile="main",
                )

    def test_logical_identity_deduplicates_collectors_and_mount_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "first-mount" / "history.db"
            source.parent.mkdir()
            row = (1, "shared", "user", "same message", "2026-01-01T00:00:00Z")
            self._create_messages_db(source, [row])
            input_one = root / "second-mount" / "one"
            input_two = root / "third-mount" / "two"
            input_one.mkdir(parents=True)
            input_two.mkdir(parents=True)
            message = {
                "id": 1,
                "role": "user",
                "content": "same message",
                "timestamp": "2026-01-01T00:00:00Z",
            }
            for directory in (input_one, input_two):
                (directory / "shared.jsonl").write_text(
                    json.dumps(message) + "\n", encoding="utf-8"
                )
            archive = root / "archive"

            self.assertEqual(
                export_sqlite(input_db=source, archive_dir=archive, profile="main"),
                self._result(exported=1),
            )
            self.assertEqual(
                export_jsonl(input_dir=input_one, archive_dir=archive, profile="main"),
                self._result(unchanged=1),
            )
            self.assertEqual(
                export_jsonl(input_dir=input_two, archive_dir=archive, profile="main"),
                self._result(unchanged=1),
            )
            manifest = sqlite3.connect(archive / "manifest.sqlite")
            self.assertEqual(
                manifest.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 1
            )
            manifest.close()
            self.assertEqual(len(list((archive / "sessions").glob("*.jsonl"))), 1)

    def test_streaming_sqlite_records_partial_and_blocked_limits(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "history.db"
            self._create_messages_db(
                source,
                [
                    (1, "limited", "user", "one", "2026-01-01T00:00:00Z"),
                    (2, "limited", "user", "two", "2026-01-01T00:01:00Z"),
                    (3, "limited", "user", "three", "2026-01-01T00:02:00Z"),
                ],
            )
            archive = root / "archive"
            partial = export_sqlite(
                input_db=source,
                archive_dir=archive,
                profile="main",
                limits=ExportLimits(max_session_messages=2, max_total_bytes=100_000),
            )
            blocked = export_sqlite(
                input_db=source,
                archive_dir=root / "blocked",
                profile="main",
                limits=ExportLimits(max_total_bytes=1),
            )

            self.assertEqual(partial, self._result(exported=1, partial=1))
            self.assertEqual(blocked, self._result(exported=1, blocked=1))
            manifest = sqlite3.connect(archive / "manifest.sqlite")
            self.assertEqual(
                manifest.execute("SELECT export_status FROM sessions").fetchone()[0],
                "partial",
            )
            manifest.close()
            blocked_manifest = sqlite3.connect(root / "blocked" / "manifest.sqlite")
            self.assertEqual(
                blocked_manifest.execute(
                    "SELECT export_status FROM sessions"
                ).fetchone()[0],
                "blocked",
            )
            blocked_manifest.close()

    def test_legacy_manifest_migrates_to_logical_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "archive"
            archive.mkdir()
            manifest = sqlite3.connect(archive / "manifest.sqlite")
            manifest.execute(
                "CREATE TABLE sessions (archive_id TEXT PRIMARY KEY, source TEXT, "
                "profile TEXT, session_id TEXT, source_path TEXT, "
                "message_count INTEGER, "
                "transcript_hash TEXT, first_timestamp TEXT, last_timestamp TEXT, "
                "exported_at TEXT, UNIQUE(source, profile, session_id))"
            )
            manifest.execute(
                "CREATE TABLE chunks (chunk_id TEXT PRIMARY KEY, archive_id TEXT, "
                "chunk_index INTEGER, message_count INTEGER, content_hash TEXT, "
                "output_path TEXT)"
            )
            manifest.executemany(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    ("old-a", "sqlite", "main", "same", "a", 1, "a", None, None, "1"),
                    ("old-b", "jsonl", "main", "same", "b", 1, "b", None, None, "2"),
                ],
            )
            manifest.commit()
            manifest.close()
            input_dir = root / "input"
            input_dir.mkdir()
            (input_dir / "same.jsonl").write_text(
                '{"role":"user","content":"new"}\n', encoding="utf-8"
            )

            export_jsonl(input_dir=input_dir, archive_dir=archive, profile="main")

            migrated = sqlite3.connect(archive / "manifest.sqlite")
            self.assertEqual(
                migrated.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 1
            )
            migrated.close()

    def test_manager_uses_environment_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "sessions"
            source.mkdir()
            (source / "one.jsonl").write_text(
                '{"role": "user", "content": "hello"}\n', encoding="utf-8"
            )
            manager = HistoryManager(
                {
                    "HISTORY_MANAGER_INPUT": str(source),
                    "HISTORY_MANAGER_ARCHIVE": str(root / "archive"),
                }
            )

            self.assertEqual(
                json.loads(manager.execute("export --source jsonl"))[
                    "exported_sessions"
                ],
                1,
            )
            self.assertEqual(json.loads(manager.execute("report"))["sessions"], 1)

    def test_review_queue_is_factual_and_resets_when_transcript_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            input_dir = root / "sessions"
            input_dir.mkdir()
            transcript = input_dir / "audit.jsonl"
            transcript.write_text(
                '{"role":"user","content":"first"}\n', encoding="utf-8"
            )
            archive = root / "archive"
            export_jsonl(input_dir=input_dir, archive_dir=archive, profile="main")

            queued = review_queue(archive)["sessions"]
            self.assertEqual(queued[0]["session_id"], "audit")
            self.assertEqual(queued[0]["status"], "new")
            self.assertIn("source_path", queued[0])
            set_review_status(
                archive_dir=archive,
                profile="main",
                session_id="audit",
                status="reviewed",
            )
            self.assertEqual(review_queue(archive)["sessions"], [])

            transcript.write_text(
                '{"role":"user","content":"changed"}\n', encoding="utf-8"
            )
            export_jsonl(input_dir=input_dir, archive_dir=archive, profile="main")
            self.assertEqual(review_queue(archive)["sessions"][0]["status"], "new")

    def test_partial_session_cannot_be_marked_reviewed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            input_dir = root / "sessions"
            input_dir.mkdir()
            (input_dir / "partial.jsonl").write_text(
                '{"role":"user","content":"content"}\n', encoding="utf-8"
            )
            archive = root / "archive"
            export_jsonl(
                input_dir=input_dir,
                archive_dir=archive,
                profile="main",
                limits=ExportLimits(max_total_bytes=1),
            )

            with self.assertRaisesRegex(CommandError, "cannot be marked reviewed"):
                set_review_status(
                    archive_dir=archive,
                    profile="main",
                    session_id="partial",
                    status="reviewed",
                )

    def test_openviking_sync_writes_redacted_chunks_idempotently(self) -> None:
        class FakeClient:
            def __init__(self) -> None:
                self.writes: list[tuple[str, str, str]] = []

            def write(self, uri: str, content: str, mode: str) -> None:
                self.writes.append((uri, content, mode))

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            input_dir = root / "sessions"
            input_dir.mkdir()
            (input_dir / "sync.jsonl").write_text(
                '{"role":"user","content":"token=not-a-real-token"}\n',
                encoding="utf-8",
            )
            archive = root / "archive"
            export_jsonl(input_dir=input_dir, archive_dir=archive, profile="main")
            create_chunks(archive_dir=archive)
            client = FakeClient()

            first = sync_openviking(
                archive_dir=archive,
                url="http://127.0.0.1:46332",
                api_key="not-a-real-key",
                client=client,
            )
            second = sync_openviking(
                archive_dir=archive,
                url="http://127.0.0.1:46332",
                api_key="not-a-real-key",
                client=client,
            )

            self.assertEqual(first, {"created": 1, "updated": 0, "skipped": 0})
            self.assertEqual(second, {"created": 0, "updated": 0, "skipped": 1})
            self.assertTrue(
                client.writes[0][0].startswith("viking://resources/hermes-history/")
            )
            self.assertNotIn("not-a-real-token", client.writes[0][1])

    def test_openviking_client_uses_documented_authenticated_write_endpoint(
        self,
    ) -> None:
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *_args) -> None:
                return None

            @staticmethod
            def read() -> bytes:
                return b'{"status":"ok","result":{}}'

        with patch(
            "hermes_history_manager.core.urllib.request.urlopen",
            return_value=FakeResponse(),
        ) as request_call:
            OpenVikingClient("http://127.0.0.1:46332", "not-a-real-key").write(
                "viking://resources/hermes-history/main/session/0001.md",
                "redacted content",
                "create",
            )

        request = request_call.call_args.args[0]
        self.assertEqual(
            request.full_url,
            "http://127.0.0.1:46332/api/v1/content/write",
        )
        self.assertEqual(request.get_header("Authorization"), "Bearer not-a-real-key")
        self.assertEqual(json.loads(request.data)["mode"], "create")

    def test_sync_all_exports_both_sources_then_chunks_and_syncs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            home = root / "profile"
            home.mkdir()
            self._create_messages_db(
                home / "state.db",
                [(1, "sqlite", "user", "sqlite message", "2026-01-01T00:00:00Z")],
            )
            sessions = home / "sessions"
            sessions.mkdir()
            (sessions / "jsonl.jsonl").write_text(
                '{"role":"user","content":"jsonl message"}\n', encoding="utf-8"
            )
            manager = HistoryManager(
                {
                    "HERMES_HOME": str(home),
                    "HISTORY_MANAGER_ARCHIVE": str(root / "archive"),
                    "HISTORY_MANAGER_OPENVIKING_URL": "http://127.0.0.1:46332",
                    "HISTORY_MANAGER_OPENVIKING_API_KEY": "not-a-real-key",
                }
            )
            with patch.object(
                HistoryManager,
                "_sync_openviking",
                return_value={"created": 2, "updated": 0, "skipped": 0},
            ):
                result = json.loads(manager.execute("sync-all --profile main"))

            self.assertEqual(result["sqlite"]["exported_sessions"], 1)
            self.assertEqual(result["jsonl"]["exported_sessions"], 1)
            self.assertEqual(result["chunks"]["chunks"], 2)
            self.assertEqual(result["openviking"]["created"], 2)

    def test_cli_and_slash_errors_have_the_same_safe_text(self) -> None:
        manager = HistoryManager({"HISTORY_MANAGER_ARCHIVE": "/tmp/archive"})
        raw_args = "chunk --max-messages nope"
        expected = "--max-messages must be a positive integer."

        self.assertEqual(command_handler(manager)(raw_args), expected)
        with self.assertRaisesRegex(SystemExit, expected):
            _cli_handler(
                manager,
                SimpleNamespace(arguments=["chunk", "--max-messages", "nope"]),
            )

    def test_cli_exits_nonzero_for_an_incomplete_export(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            input_dir = root / "sessions"
            input_dir.mkdir()
            (input_dir / "one.jsonl").write_text(
                '{"role":"user","content":"message"}\n', encoding="utf-8"
            )
            manager = HistoryManager(
                {
                    "HISTORY_MANAGER_INPUT": str(input_dir),
                    "HISTORY_MANAGER_ARCHIVE": str(root / "archive"),
                }
            )

            with self.assertRaises(SystemExit) as error:
                with redirect_stdout(io.StringIO()):
                    _cli_handler(
                        manager,
                        SimpleNamespace(
                            arguments=[
                                "export",
                                "--source",
                                "jsonl",
                                "--max-total-bytes",
                                "1",
                            ]
                        ),
                    )
            self.assertEqual(error.exception.code, 2)

    def test_manager_does_not_infer_a_profile_home(self) -> None:
        manager = HistoryManager({"HISTORY_MANAGER_INPUT": "/tmp/source.db"})

        with self.assertRaisesRegex(CommandError, "Set HERMES_HOME"):
            manager.execute("report")

    def test_redactor_removes_common_secret_forms(self) -> None:
        redacted = redact_text("password=not-a-real-password sk-not-a-real-key")

        self.assertNotIn("not-a-real-password", redacted)
        self.assertNotIn("sk-not-a-real-key", redacted)

    @staticmethod
    def _result(
        *, exported: int = 0, unchanged: int = 0, partial: int = 0, blocked: int = 0
    ) -> dict[str, int]:
        return {
            "exported_sessions": exported,
            "unchanged_sessions": unchanged,
            "partial_sessions": partial,
            "blocked_sessions": blocked,
        }


if __name__ == "__main__":
    unittest.main()
