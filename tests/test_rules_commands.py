import pytest
from helpers import make_session, tags

from honeylab.rules import writes
from honeylab.shell import split_commands


@pytest.mark.parametrize(
    ("line", "paths"),
    [
        ("echo k >> ~/.ssh/authorized_keys", ["~/.ssh/authorized_keys"]),
        ("echo k > /etc/rc.local", ["/etc/rc.local"]),
        ("cat < /etc/passwd", []),
        ("echo k | tee -a /etc/crontab /tmp/x", ["/etc/crontab", "/tmp/x"]),
        ("cp /tmp/a /etc/init.d/a", ["/etc/init.d/a"]),
        ("mv -f a b", ["b"]),
        ("ln -sf /dev/null ~/.bash_history", ["~/.bash_history"]),
        ("sed -i 's/x/y/' ~/.bashrc", ["~/.bashrc"]),
        ("sed 's/x/y/' ~/.bashrc", []),
        ("cp onlyone", []),
        ("ls -la", []),
    ],
)
def test_writes(line, paths):
    cmd = split_commands(line)[-1]  # the last command of a pipeline
    assert writes(cmd) == paths


def test_no_commands_no_command_tags():
    assert tags(make_session(["ls", "cd /tmp", "pwd", "exit"])) == {}


# --- T1082 system information discovery --------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "uname -a",
        "cat /proc/cpuinfo | grep name | wc -l",
        "grep -c ^processor /proc/cpuinfo",
        "free -m",
        "lscpu",
        "/usr/bin/nproc",
        "head -1 < /proc/meminfo",
        "cat /etc/os-release",
    ],
)
def test_discovery(line):
    assert tags(make_session([line]))["T1082"] == [line]


@pytest.mark.parametrize("line", ["ls /proc", "echo uname", "cat /etc/passwd", "cd /proc"])
def test_not_discovery(line):
    assert "T1082" not in tags(make_session([line]))
