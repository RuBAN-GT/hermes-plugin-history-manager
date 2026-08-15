from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path

from hermes_history_manager.plugin import register


class FakeContext:
    def __init__(self) -> None:
        self.commands = []
        self.cli_commands = []

    def register_command(self, *args, **kwargs) -> None:
        self.commands.append((args, kwargs))

    def register_cli_command(self, *args, **kwargs) -> None:
        self.cli_commands.append((args, kwargs))


class PluginRegistrationTests(unittest.TestCase):
    def test_registers_cli_and_slash_commands(self) -> None:
        context = FakeContext()

        register(context)

        self.assertEqual(context.commands[0][0][0], "history-manager")
        self.assertEqual(context.cli_commands[0][0][0], "history-manager")

    def test_directory_plugin_shim_imports(self) -> None:
        root = Path(__file__).parents[1]
        package_name = "hermes_plugins.history_manager_test"
        parent = types.ModuleType("hermes_plugins")
        parent.__path__ = []
        sys.modules["hermes_plugins"] = parent
        try:
            spec = importlib.util.spec_from_file_location(
                package_name,
                root / "__init__.py",
                submodule_search_locations=[str(root)],
            )
            module = importlib.util.module_from_spec(spec)
            sys.modules[package_name] = module
            assert spec.loader is not None
            spec.loader.exec_module(module)
            self.assertTrue(callable(module.register))
        finally:
            sys.modules.pop(package_name, None)
            sys.modules.pop("hermes_plugins", None)


if __name__ == "__main__":
    unittest.main()
