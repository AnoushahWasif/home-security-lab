import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from honeylab.events import (
    MAX_LINE_BYTES,
    TRUNCATED,
    EventError,
    ParseStats,
    parse_line,
    parse_lines,
    safe_text,
)

FIXTURES = Path(__file__).parent / "fixtures"
BASE = {
    "eventid": "cowrie.command.input",
    "timestamp": "2026-11-30T10:00:00Z",
    "session": "a1b2c3d4e5f6",
    "src_ip": "203.0.113.7",
    "sensor": "web-prod-02",
    "input": "uname -a",
}


def line(**changes) -> str:
    obj = {**BASE, **changes}
    return json.dumps({k: v for k, v in obj.items() if v is not ...})


def reason(text: str | bytes) -> str:
    with pytest.raises(EventError) as exc:
        parse_line(text)
    return str(exc.value)


# --- the normal case ---------------------------------------------------------------------


def test_synthetic_fixture_parses_completely():
    stats = ParseStats()
    raw = FIXTURES.joinpath("synthetic.jsonl").read_bytes().splitlines()
    events = list(parse_lines(raw, stats))
    assert stats.events == 15 and stats.rejected_total == 0
    assert {e.session for e in events} == {"a1b2c3d4e5f6", "0f0e0d0c0b0a"}
    assert {e.sensor for e in events} == {"web-prod-02"}


def test_fields_are_typed_and_unknown_ones_dropped():
    event = parse_line(
        line(
            eventid="cowrie.session.connect",
            protocol="ssh",
            src_port=51234,
            dst_port=2222,
            message="anything",
            input=...,
        )
    )
    assert dict(event.data) == {"protocol": "ssh", "src_port": 51234, "dst_port": 2222}


def test_timestamps_become_utc():
    event = parse_line(line(timestamp="2026-11-30T15:00:00+05:00"))
    assert event.timestamp == datetime(2026, 11, 30, 10, tzinfo=UTC)


def test_ipv6_is_normalised():
    assert parse_line(line(src_ip="2001:DB8:0:0::42")).src_ip == "2001:db8::42"


def test_sensor_is_optional():
    assert parse_line(line(sensor=...)).sensor == ""


@pytest.mark.parametrize("duration", ["9.1", 9.1, 9])
def test_duration_as_string_or_number(duration):
    event = parse_line(line(eventid="cowrie.session.closed", duration=duration, input=...))
    assert event.data["duration"] == pytest.approx(float(duration))


def test_unknown_eventid_is_kept_without_fields():
    event = parse_line(line(eventid="cowrie.client.size", width=80))
    assert event.eventid == "cowrie.client.size" and dict(event.data) == {}


# --- hostile input -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("[]", "line is not a JSON object"),
        ('"just a string"', "line is not a JSON object"),
        ("{not json", "line is not valid JSON"),
        (line(input=...)[:-1] + ', "x": NaN}', "NaN or Infinity in JSON"),
        (line()[:-1] + ', "input": "rm -rf /"}', "duplicate key"),
        (line(eventid="cowrie.x;rm -rf"), "missing or malformed eventid"),
        (line(eventid=1), "missing or malformed eventid"),
        (line(session="../../etc"), "missing or malformed session id"),
        (line(sensor="\x1b[2Jbox"), "malformed sensor"),
        (line(src_ip="evil.example"), "missing or malformed src_ip"),
        (line(src_ip=...), "missing or malformed src_ip"),
        (line(timestamp="yesterday"), "timestamp is not ISO 8601"),
        (line(timestamp="2026-11-30T10:00:00"), "timestamp has no time zone"),
        (line(input=["uname"]), "input is not a string"),
        (
            line(eventid="cowrie.session.connect", src_port=70000),
            "src_port is not an integer in range",
        ),
        (
            line(eventid="cowrie.session.connect", src_port=True),
            "src_port is not an integer in range",
        ),
        (line(eventid="cowrie.session.file_download", shasum="../x"), "shasum is not a sha256"),
        (line(eventid="cowrie.session.closed", duration="1e400"), "duration is not a duration"),
        (line(eventid="cowrie.session.closed", duration=-1), "duration is not a duration"),
    ],
)
def test_bad_lines_are_rejected_with_a_fixed_reason(text, expected):
    assert reason(text) == expected


def test_invalid_utf8_is_rejected():
    assert reason(line().encode()[:-2] + b'\xff"}') == "line is not valid UTF-8"


def test_huge_line_is_rejected_before_parsing():
    assert reason(line(input="A" * MAX_LINE_BYTES)) == "line too long"


def test_deep_nesting_never_crashes():
    # 40 KB, under the line cap. Older Pythons hit their recursion limit on this (the line
    # is rejected); newer ones parse it, and the unknown field is dropped. Either way the
    # RecursionError never escapes.
    deep = line()[:-1] + ', "x": ' + "[" * 20_000 + "]" * 20_000 + "}"
    assert len(deep) < MAX_LINE_BYTES
    try:
        event = parse_line(deep)
    except EventError as exc:
        assert str(exc) == "line is nested too deeply"
    else:
        assert "x" not in event.data and event.text("input") == "uname -a"


def test_long_command_is_cut_and_marked():
    event = parse_line(line(input="A" * 5000))
    assert event.text("input") == "A" * 4096 + TRUNCATED
    assert event.truncated == {"input"}


def test_lone_surrogate_becomes_replacement_character():
    event = parse_line(line(input=...)[:-1] + ', "input": "a\\ud800b"}')
    assert event.text("input") == "a�b"
    event.text("input").encode("utf-8")  # must not raise


def test_escape_codes_and_nul_are_kept_as_evidence():
    event = parse_line(line(input="echo \x1b[2J\x00done"))
    assert event.text("input") == "echo \x1b[2J\x00done"


def test_parse_lines_counts_and_carries_on():
    stats = ParseStats()
    events = list(parse_lines([line(), "garbage", "", "  \r\n", line(src_ip="x"), line()], stats))
    assert len(events) == 2
    assert (stats.lines, stats.events, stats.blank) == (6, 2, 2)
    assert stats.rejected == {"line is not valid JSON": 1, "missing or malformed src_ip": 1}


def test_rejection_reasons_never_echo_the_line():
    secret = "SECRET-PAYLOAD"
    for bad in [secret, line(src_ip=secret), line(input=[secret]), line(timestamp=secret)]:
        assert secret not in reason(bad)


# --- safe_text ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("ls -la", "ls -la"),
        ("\x1b[31mred\x1b[0m", "\\x1b[31mred\\x1b[0m"),
        ("a\x00b\x07c", "a\\x00b\\x07c"),
        ("line1\nline2\r", "line1\\x0aline2\\x0d"),
        ("\x9b2J", "\\x9b2J"),
        ("rm \u202eexe.txt", "rm \\u202eexe.txt"),
        ("zero\u200bwidth", "zero\\u200bwidth"),
        ("wget ünïcode", "wget ünïcode"),
    ],
)
def test_safe_text(raw, shown):
    assert safe_text(raw) == shown


def test_safe_text_cuts_long_text():
    assert safe_text("x" * 500, limit=10) == "x" * 10 + "…"


# --- unambiguous escapes (#17) -----------------------------------------------------------


def test_typed_backslash_sequence_cannot_pose_as_an_escape():
    real = safe_text("a\x1bb")
    typed = safe_text("a" + "\\" + "x1bb")
    assert real == "a" + "\\" + "x1bb"
    assert typed == "a" + "\\" * 2 + "x1bb"
    assert real != typed


def test_backslashes_in_ordinary_commands_are_doubled():
    assert safe_text("echo -e " + "\\" + "x41") == "echo -e " + "\\" * 2 + "x41"


def test_no_invisible_or_bidi_characters_in_source():
    """Trojan Source guard: what the code says must be what it looks like."""
    import pathlib
    import unicodedata

    root = pathlib.Path(__file__).parent.parent
    for path in [*root.glob("src/**/*.py"), *root.glob("tests/**/*.py")]:
        for n, char in enumerate(path.read_text(encoding="utf-8")):
            category = unicodedata.category(char)
            if char not in "\n\t" and category in ("Cc", "Cf", "Zl", "Zp"):
                raise AssertionError(f"{path.name}: U+{ord(char):04X} ({category}) at {n}")
