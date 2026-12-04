from datetime import UTC, datetime, timedelta

from honeylab.attack import MAX_EVIDENCE, Evidence, Technique, View, tag_session
from honeylab.sessions import Command, LoginAttempt, Session

T0 = datetime(2026, 11, 30, 10, tzinfo=UTC)


def make_session(commands: list[str] = (), logins: list[tuple[str, str, bool]] = ()) -> Session:
    """A hand-made session: logins first, then commands, one second apart."""
    s = Session("a1b2c3d4e5f6", "web-prod-02", "203.0.113.7", T0, T0)
    clock = iter(T0 + timedelta(seconds=i) for i in range(1, 10_000))
    s.logins = [LoginAttempt(next(clock), u, p, ok) for u, p, ok in logins]
    s.commands = [Command(next(clock), c) for c in commands]
    return s


def test_technique_url():
    assert Technique("T1110.001", "x").url == "https://attack.mitre.org/techniques/T1110/001/"
    assert Technique("T1082", "x").url == "https://attack.mitre.org/techniques/T1082/"


def test_view_splits_each_line_once():
    view = View(make_session(["cd /tmp; busybox wget http://x/a", "uname"]))
    assert [(line.input[:5], cmd.name) for line, cmd in view.simple] == [
        ("cd /t", "cd"),
        ("cd /t", "wget"),
        ("uname", "uname"),
    ]
    assert view.simple is view.simple  # cached


def test_no_evidence_no_tag():
    assert tag_session(make_session(["ls"]), rules=[(Technique("T0", "never"), lambda v: [])]) == []


def test_evidence_is_merged_deduplicated_capped_and_counted():
    t = Technique("T9999", "test")
    ev = [Evidence(T0 + timedelta(seconds=i), "command", f"c{i}") for i in range(8)]
    rules = [(t, lambda v: ev[4:] + ev[:1]), (t, lambda v: ev[:4])]  # two rules, one overlap
    (tag,) = tag_session(make_session(), rules=rules)
    assert tag.total == 8
    assert [e.detail for e in tag.evidence] == [f"c{i}" for i in range(MAX_EVIDENCE)]


def test_tags_sorted_by_technique_id():
    hit = lambda v: [Evidence(T0, "command", "x")]  # noqa: E731
    rules = [(Technique("T2", "b"), hit), (Technique("T1", "a"), hit)]
    assert [t.technique.id for t in tag_session(make_session(), rules=rules)] == ["T1", "T2"]
