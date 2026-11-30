import pytest

import honeylab
from honeylab import cli


def test_version():
    assert honeylab.__version__ == "0.1.0"


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0 and "0.1.0" in capsys.readouterr().out


def test_cli_without_a_command_prints_help(capsys):
    assert cli.main([]) == 0
    assert "usage: honeylab" in capsys.readouterr().out
