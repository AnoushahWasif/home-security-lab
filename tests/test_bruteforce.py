from datetime import timedelta

from helpers import T0, make_session

from honeylab.bruteforce import source_findings
from honeylab.sessions import LoginAttempt


def connection(n: int, logins, src="198.51.100.9"):
    """One connection from `src` with the given (user, password) tries, n minutes in."""
    s = make_session()
    s.id, s.src_ip = f"{n:012x}", src
    s.logins = [LoginAttempt(T0 + timedelta(minutes=n), u, p, False) for u, p in logins]
    return s


def test_one_guess_per_connection_is_still_guessing():
    passwords = ["123456", "admin", "root", "password", "qwerty", "1234"]
    sessions = [connection(i, [("root", p)]) for i, p in enumerate(passwords)]
    (finding,) = source_findings(sessions)
    assert finding.technique_id == "T1110.001" and finding.subject == "root"
    assert (finding.distinct, finding.attempts, finding.connections) == (6, 6, 6)
    assert finding.last - finding.first == timedelta(minutes=5)
    assert "6 passwords for root over 6 connections from this source" in finding.describe()


def test_spraying_across_connections():
    users = ["root", "admin", "ubuntu", "pi", "oracle"]
    (finding,) = source_findings([connection(i, [(u, "123456")]) for i, u in enumerate(users)])
    assert finding.technique_id == "T1110.003" and finding.subject == "123456"


def test_below_threshold_or_one_connection_is_not_reported():
    few = [connection(i, [("root", p)]) for i, p in enumerate(["a", "b", "c", "d"])]
    one = [connection(0, [("root", p) for p in "abcdefg"])]
    assert source_findings(few) == [] and source_findings(one) == []


def test_sources_are_not_mixed():
    passwords = ["a1", "b2", "c3", "d4", "e5", "f6"]
    split = [connection(i, [("root", p)], src=f"198.51.100.{i}") for i, p in enumerate(passwords)]
    assert source_findings(split) == []


def test_tag_sessions_adds_source_evidence_to_each_connection():
    from honeylab.attack import tag_session, tag_sessions

    passwords = ["123456", "admin", "root", "password", "qwerty"]
    sessions = [connection(i, [("root", p)]) for i, p in enumerate(passwords)]
    assert all(tag_session(s) == [] for s in sessions)  # alone, each looks like nothing
    for tags in tag_sessions(sessions):
        (tag,) = tags
        assert tag.technique.id == "T1110.001"
        assert tag.technique.name == "Brute Force: Password Guessing"
        assert tag.evidence[0].kind == "source"


def test_source_and_session_evidence_merge_under_one_tag():
    from honeylab.attack import tag_sessions

    first = connection(0, [("root", "a"), ("root", "b")])  # guessing within the session too
    rest = [connection(i, [("root", p)]) for i, p in enumerate(["c", "d", "e"], start=1)]
    tags = tag_sessions([first, *rest])
    (tag,) = tags[0]
    assert {e.kind for e in tag.evidence} == {"login", "source"}
    assert tag.total == 3  # two logins and the source finding
