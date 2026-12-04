from helpers import make_session

from honeylab.attack import tag_session


def tags(session) -> dict[str, list[str]]:
    return {t.technique.id: [e.detail for e in t.evidence] for t in tag_session(session)}


# --- T1110.001 password guessing ---------------------------------------------------------


def test_one_user_several_passwords_is_guessing():
    s = make_session(logins=[("root", "123456", False), ("root", "admin", False)])
    assert tags(s)["T1110.001"] == ["root / 123456 (failed)", "root / admin (failed)"]


def test_the_accepted_guess_is_evidence_too():
    s = make_session(logins=[("root", "123456", False), ("root", "root", True)])
    assert tags(s)["T1110.001"][-1] == "root / root (accepted)"


def test_one_password_per_session_is_not_guessing():
    s = make_session(logins=[("root", "root", True)])
    assert "T1110.001" not in tags(s)


def test_same_password_repeated_is_not_guessing():
    s = make_session(logins=[("root", "admin", False), ("root", "admin", False)])
    assert "T1110.001" not in tags(s)


# --- T1110.003 password spraying ---------------------------------------------------------


def test_one_password_many_users_is_spraying():
    s = make_session(logins=[(u, "123456", False) for u in ("root", "admin", "ubuntu")])
    assert len(tags(s)["T1110.003"]) == 3
    assert "T1110.001" not in tags(s)


def test_two_users_is_not_yet_spraying():
    s = make_session(logins=[(u, "123456", False) for u in ("root", "admin")])
    assert "T1110.003" not in tags(s)


def test_guessing_and_spraying_can_both_hold():
    pairs = [("root", "123456"), ("admin", "123456"), ("pi", "123456"), ("root", "toor")]
    s = make_session(logins=[(u, p, False) for u, p in pairs])
    assert {"T1110.001", "T1110.003"} <= tags(s).keys()


# --- T1078 valid accounts ----------------------------------------------------------------


def test_accepted_login_then_commands_is_valid_accounts():
    s = make_session(["uname -a", "w"], logins=[("root", "root", True)])
    assert tags(s)["T1078"] == ["root / root (accepted)", "uname -a"]


def test_accepted_login_without_commands_is_not_tagged():
    assert "T1078" not in tags(make_session(logins=[("root", "root", True)]))


def test_failed_logins_with_commands_are_not_valid_accounts():
    # Can't happen in Cowrie; a doctored log mustn't produce the tag anyway.
    s = make_session(["uname"], logins=[("root", "x", False)])
    assert "T1078" not in tags(s)


def test_harmless_session_gets_no_login_tags():
    assert tags(make_session()) == {}


def test_fixture_bot_session_end_to_end():
    from pathlib import Path

    from honeylab.events import parse_lines
    from honeylab.sessions import build_sessions

    raw = (Path(__file__).parent / "fixtures" / "synthetic.jsonl").read_bytes().splitlines()
    bot, telnet = build_sessions(parse_lines(raw))
    assert {"T1110.001", "T1078"} <= tags(bot).keys()
    assert tags(telnet) == {}  # one failed login, nothing else
