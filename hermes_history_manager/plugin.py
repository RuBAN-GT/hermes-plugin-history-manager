"""Hermes transport adapters."""

from __future__ import annotations

import sqlite3
from typing import Any

from .core import CommandError, HistoryManager


def _cli_setup(parser: Any) -> None:
    parser.add_argument(
        "arguments", nargs="*", help="history-manager action and options"
    )


def _cli_handler(manager: HistoryManager, args: Any) -> None:
    try:
        print(manager.execute(" ".join(args.arguments)))
    except CommandError as error:
        print(error)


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
        args_hint="<inspect|export|chunk|bundle|report> [options]",
    )
    ctx.register_cli_command(
        "history-manager",
        "Export and prepare Hermes session history for analysis",
        _cli_setup,
        lambda args: _cli_handler(manager, args),
        description="Read-only session archive management.",
    )
