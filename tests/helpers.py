"""Hand-made sessions for rule tests."""

from datetime import UTC, datetime, timedelta

from honeylab.sessions import Command, LoginAttempt, Session

T0 = datetime(2026, 11, 30, 10, tzinfo=UTC)


def make_session(commands: list[str] = (), logins: list[tuple[str, str, bool]] = ()) -> Session:
    """A hand-made session: logins first, then commands, one second apart."""
    s = Session("a1b2c3d4e5f6", "web-prod-02", "203.0.113.7", T0, T0)
    clock = iter(T0 + timedelta(seconds=i) for i in range(1, 10_000))
    s.logins = [LoginAttempt(next(clock), u, p, ok) for u, p, ok in logins]
    s.commands = [Command(next(clock), c) for c in commands]
    return s


def tags(session: Session) -> dict[str, list[str]]:
    """Technique id -> evidence details, for asserting on."""
    from honeylab.attack import tag_session

    return {t.technique.id: [e.detail for e in t.evidence] for t in tag_session(session)}
