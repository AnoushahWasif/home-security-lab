import json
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from honeylab.events import parse_line, parse_lines
from honeylab.sessions import build_sessions

FIXTURES = Path(__file__).parent / "fixtures"
T0 = datetime(2026, 11, 30, 10, tzinfo=UTC)


def ev(eventid: str, seconds: float = 0, session="aaaa0000bbbb", src_ip="203.0.113.7", **fields):
    obj = {
        "eventid": eventid,
        "timestamp": (T0 + timedelta(seconds=seconds)).isoformat(),
        "session": session,
        "src_ip": src_ip,
        "sensor": fields.pop("sensor", "web-prod-02"),
        **fields,
    }
    return parse_line(json.dumps(obj))


def fixture_events():
    return list(parse_lines(FIXTURES.joinpath("synthetic.jsonl").read_bytes().splitlines()))


def test_fixture_bot_session():
    bot, telnet = build_sessions(fixture_events())
    assert (bot.id, bot.protocol, bot.client_version) == ("a1b2c3d4e5f6", "ssh", "SSH-2.0-Go")
    assert bot.hassh == "0a07365cc01fa9fc82608ba4019af499"
    assert [(a.username, a.password, a.success) for a in bot.logins] == [
        ("root", "123456", False),
        ("root", "admin", False),
        ("root", "root", True),
    ]
    assert bot.logged_in and not bot.partial
    assert len(bot.commands) == 3 and bot.commands[0].input.startswith("uname -a")
    assert [c.input for c in bot.unknown_commands] == ["./x86"]
    assert [(d.url, d.failed) for d in bot.downloads] == [("http://198.51.100.20/x86", False)]
    assert bot.duration == pytest.approx(9.1)
    assert bot.events == 12

    assert (telnet.protocol, telnet.src_ip, telnet.logged_in) == ("telnet", "2001:db8::42", False)
    assert telnet.commands == [] and telnet.duration == pytest.approx(1.5)


def test_order_of_lines_does_not_matter():
    events = fixture_events()
    shuffled = events[:]
    random.Random(7).shuffle(shuffled)
    expected = build_sessions(events)
    assert build_sessions(shuffled) == expected


def test_session_split_across_files_is_partial():
    # Yesterday's file ended mid-session: today's has no connect for it.
    (session,) = build_sessions(
        [ev("cowrie.command.input", 5, input="ls"), ev("cowrie.session.closed", 9, duration=9)]
    )
    assert session.partial and session.seen_close and not session.seen_connect
    assert session.protocol is None and session.duration == 9.0


def test_open_session_duration_is_first_to_last_event():
    (session,) = build_sessions(
        [ev("cowrie.session.connect", 0, protocol="ssh"), ev("cowrie.command.input", 30, input="w")]
    )
    assert session.partial and session.duration == 30.0


def test_same_session_id_on_two_sensors_stays_apart():
    sessions = build_sessions(
        [
            ev("cowrie.session.connect", 0, sensor="box-1", protocol="ssh"),
            ev("cowrie.session.connect", 1, sensor="box-2", protocol="ssh"),
        ]
    )
    assert [s.sensor for s in sessions] == ["box-1", "box-2"]


def test_planted_event_from_another_ip_is_counted_not_merged():
    (session,) = build_sessions(
        [
            ev("cowrie.command.input", -60, src_ip="198.51.100.99", input="planted"),
            ev("cowrie.session.connect", 0, protocol="ssh"),
            ev("cowrie.command.input", 5, input="uname"),
        ]
    )
    assert session.src_ip == "203.0.113.7"
    assert [c.input for c in session.commands] == ["uname"]
    assert session.src_ip_conflicts == 1
    assert session.start == T0 and session.events == 2  # the planted time isn't used


def test_first_value_wins_for_one_off_fields():
    (session,) = build_sessions(
        [
            ev("cowrie.client.version", 0, version="SSH-2.0-first"),
            ev("cowrie.client.version", 1, version="SSH-2.0-second"),
        ]
    )
    assert session.client_version == "SSH-2.0-first"


def test_keys_forwards_uploads_and_failed_downloads():
    (session,) = build_sessions(
        [
            ev(
                "cowrie.client.fingerprint",
                0,
                username="root",
                fingerprint="aa:bb",
                type="ssh-rsa",
                key="AAAA",
            ),
            ev("cowrie.direct-tcpip.request", 1, dst_ip="192.0.2.1", dst_port=25),
            ev("cowrie.session.file_upload", 2, filename="x.sh", shasum="0" * 64),
            ev("cowrie.session.file_download.failed", 3, url="http://192.0.2.9/y"),
        ]
    )
    assert (
        session.key_offers[0].fingerprint == "aa:bb" and session.key_offers[0].key_type == "ssh-rsa"
    )
    assert (session.forwards[0].dst_ip, session.forwards[0].dst_port) == ("192.0.2.1", 25)
    assert session.uploads[0].shasum == "0" * 64
    assert session.downloads[0].failed and session.downloads[0].shasum is None


def test_truncated_command_is_marked():
    (session,) = build_sessions([ev("cowrie.command.input", 0, input="A" * 5000)])
    assert session.commands[0].truncated


def test_no_events_no_sessions():
    assert build_sessions([]) == []
