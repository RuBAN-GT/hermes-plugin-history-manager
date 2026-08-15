"""Hermes transport adapters."""

from __future__ import annotations

import json
import shlex
import sqlite3
from typing import Any

from .core import CommandError, HistoryManager


def _cli_setup(parser: Any) -> None:
    parser.add_argument(
        "arguments", nargs="*", help="history-manager action and options"
    )


def _cli_handler(manager: HistoryManager, args: Any) -> None:
    try:
        result = manager.execute(shlex.join(args.arguments))
        print(result)
        try:
            payload = json.loads(result)
        except json.JSONDecodeError:
            return
        if payload.get("partial_sessions", 0) or payload.get("blocked_sessions", 0):
            raise SystemExit(2)
    except (CommandError, OSError, sqlite3.Error, ValueError) as error:
        raise SystemExit(str(error)) from None


def command_handler(manager: HistoryManager):
    def handle(raw_args: str) -> str:
        try:
            return manager.execute(raw_args)
        except (CommandError, OSError, sqlite3.Error, ValueError) as error:
            return str(error)

    return handle


def register(ctx: Any) -> None:
    """Register identical CLI and slash-command behavior."""
    manager = HistoryManager()
    ctx.register_command(
        "history-manager",
        command_handler(manager),
        description="Export and prepare Hermes session history for analysis",
        args_hint=(
            "<inspect|export|chunk|bundle|report|queue|review|sync-openviking> "
            "or sync-all [options]"
        ),
    )
    ctx.register_cli_command(
        "history-manager",
        "Export and prepare Hermes session history for analysis",
        _cli_setup,
        lambda args: _cli_handler(manager, args),
        description="Read-only session archive management.",
    )
