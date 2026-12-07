from argparse import Namespace

import pytest

from wapitiCore.attack.modules.core import all_modules, common_modules, passive_modules
from wapitiCore.main.wapiti import handle_special_commands


def test_list_modules_shows_every_module(capsys):
    with pytest.raises(SystemExit):
        handle_special_commands(Namespace(scope="folder", list_modules=True))

    lines = capsys.readouterr().out.splitlines()
    listed = {}
    for index, line in enumerate(lines):
        if line.startswith("\t") and not line.startswith("\t\t"):
            name, _, tags = line.strip().partition(" ")
            listed[name] = (tags, lines[index + 1].strip())

    assert set(listed) == all_modules
    for name, (tags, description) in listed.items():
        assert description, f"{name} has no description"
        assert ("passive" in tags) == (name in passive_modules)
        assert ("used by default" in tags) == (name in common_modules)
