from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from hermes_history_manager.core import (
    CommandError,
    HistoryManager,
    SQLiteLayout,
    create_chunks,
    create_openviking_bundle,
    export_jsonl,
    export_sqlite,
    inspect_sqlite,
    redact_text,
)


class HistoryArchiveTests(unittest.TestCase):
    def test_sqlite_export_is_read_only_redacted_and_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "history.db"
            database = sqlite3.connect(source)
            database.execute(
                "CREATE TABLE messages (id INTEGER, session_id TEXT, role TEXT, "
                "content TEXT, created_at TEXT)"
            )
            database.execute(
                "INSERT INTO messages VALUES "
                "(1, 's-1', 'user', 'token=private-value', '2026-01-01T00:00:00Z')"
            )
            database.execute(
                "INSERT INTO messages VALUES "
                "(2, 's-1', 'assistant', 'safe response', '2026-01-01T00:01:00Z')"
            )
            database.commit()
            database.close()
            archive = root / "archive"

            first = export_sqlite(input_db=source, archive_dir=archive, profile="main")
            second = export_sqlite(input_db=source, archive_dir=archive, profile="main")

            self.assertEqual(first, {"exported_sessions": 1, "unchanged_sessions": 0})
            self.assertEqual(second, {"exported_sessions": 0, "unchanged_sessions": 1})
            transcript = next((archive / "sessions").glob("*.jsonl")).read_text(
                encoding="utf-8"
            )
            self.assertIn("[REDACTED]", transcript)
            self.assertNotIn("private-value", transcript)
            self.assertEqual(
                sqlite3.connect(source)
                .execute("SELECT COUNT(*) FROM messages")
                .fetchone()[0],
                2,
            )

    def test_explicit_sqlite_layout_supports_unknown_column_names(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "holographic.db"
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

            self.assertEqual(result["exported_sessions"], 1)
            self.assertEqual(
                inspect_sqlite(source)["ledger"], ["turn", "speaker", "payload"]
            )

    def test_jsonl_chunks_and_openviking_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            input_dir = root / "input"
            input_dir.mkdir()
            (input_dir / "session.jsonl").write_text(
                "\n".join(
                    json.dumps(
                        {"id": index, "role": "user", "content": f"message {index}"}
                    )
                    for index in range(1, 4)
                )
                + "\n",
                encoding="utf-8",
            )
            archive = root / "archive"

            export_jsonl(input_dir=input_dir, archive_dir=archive, profile="main")
            self.assertEqual(
                create_chunks(archive_dir=archive, max_messages=2), {"chunks": 2}
            )
            self.assertEqual(
                create_openviking_bundle(archive_dir=archive), {"documents": 2}
            )
            self.assertEqual(len(list((archive / "openviking").rglob("*.md"))), 2)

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

    def test_manager_does_not_infer_a_profile_home(self) -> None:
        manager = HistoryManager({"HISTORY_MANAGER_INPUT": "/tmp/source.db"})

        with self.assertRaisesRegex(CommandError, "Set HERMES_HOME"):
            manager.execute("report")

    def test_redactor_removes_common_secret_forms(self) -> None:
        redacted = redact_text(
            "password=hunter2 Authorization: Bearer abc.def sk-live-token"
        )

        self.assertNotIn("hunter2", redacted)
        self.assertNotIn("abc.def", redacted)
        self.assertNotIn("sk-live-token", redacted)


if __name__ == "__main__":
    unittest.main()
