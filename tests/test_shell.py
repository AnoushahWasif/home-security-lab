import time

import pytest

from honeylab.shell import split_commands


def argvs(line: str) -> list[tuple[str, ...]]:
    return [c.argv for c in split_commands(line)]


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("uname -a", [("uname", "-a")]),
        ("cd /tmp; wget http://x/a", [("cd", "/tmp"), ("wget", "http://x/a")]),
        ("a && b || c", [("a",), ("b",), ("c",)]),
        (
            "cat /proc/cpuinfo | grep name | wc -l",
            [("cat", "/proc/cpuinfo"), ("grep", "name"), ("wc", "-l")],
        ),
        ("nohup ./a &", [("nohup", "./a")]),
        ("a\nb", [("a",), ("b",)]),
        ("echo $(uname -m)", [("echo",), ("uname", "-m")]),
        ("echo `whoami`", [("echo",), ("whoami",)]),
        ("(cd /tmp && ls)", [("cd", "/tmp"), ("ls",)]),
        ("", []),
        (" ;; ;", []),
    ],
)
def test_split(line, expected):
    assert argvs(line) == expected


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("echo 'a; b'", [("echo", "a; b")]),
        ('echo "a | b"', [("echo", "a | b")]),
        ('echo "say \\"hi\\""', [("echo", 'say "hi"')]),
        ("echo 'it'\\''s'", [("echo", "it's")]),
        ('echo ""', [("echo", "")]),
        ("echo a\\ b", [("echo", "a b")]),
        ("echo a\\\nb", [("echo", "ab")]),
        ("echo 'unclosed; rm x", [("echo", "unclosed; rm x")]),
    ],
)
def test_quotes_and_escapes(line, expected):
    assert argvs(line) == expected


def test_redirects():
    (cmd,) = split_commands('echo "ssh-rsa AAAA" >> ~/.ssh/authorized_keys')
    assert cmd.argv == ("echo", "ssh-rsa AAAA")
    assert cmd.redirects == ((">>", "~/.ssh/authorized_keys"),)


@pytest.mark.parametrize(
    ("line", "redirects"),
    [
        ("a >/dev/null 2>&1", ((">", "/dev/null"),)),
        ("a 2>/dev/null", ((">", "/dev/null"),)),
        ("a &>/dev/null", ((">", "/dev/null"),)),
        ("a>out", ((">", "out"),)),
        ("a < in", (("<", "in"),)),
        ("a >&-", ()),
    ],
)
def test_redirect_shapes(line, redirects):
    (cmd,) = split_commands(line)
    assert cmd.argv == ("a",) and cmd.redirects == redirects


def test_name_drops_the_path():
    (cmd,) = split_commands("/usr/bin/wget -q http://x/a")
    assert cmd.name == "wget" and cmd.args == ("-q", "http://x/a")


def test_text_rebuilds_a_readable_command():
    (cmd,) = split_commands("echo  'x'   >>  f")
    assert cmd.text() == "echo x >>f"


def test_hostile_line_costs_linear_time():
    line = ("'" + "a" * 10_000 + "' ; ") * 50 + "$(" * 10_000 + '"' * 10_001
    started = time.perf_counter()
    split_commands(line)
    assert time.perf_counter() - started < 1.0
