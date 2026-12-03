"""Rebuild attacker sessions from Cowrie events.

One TCP connection to Cowrie is one session: connect, client version and key exchange,
login tries, commands, downloads, close. Logs are rotated daily, so a session can start in
one file and end in the next; it's still built, and marked partial if its connect or close
wasn't seen.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

from honeylab.events import Event


@dataclass(frozen=True, slots=True)
class LoginAttempt:
    timestamp: datetime
    username: str
    password: str
    success: bool


@dataclass(frozen=True, slots=True)
class Command:
    timestamp: datetime
    input: str
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class Download:
    timestamp: datetime
    url: str | None
    shasum: str | None  # None when the fetch failed
    failed: bool = False


@dataclass(frozen=True, slots=True)
class Upload:
    timestamp: datetime
    filename: str | None
    shasum: str | None


@dataclass(frozen=True, slots=True)
class KeyOffer:
    """A public key the client tried to log in with (cowrie.client.fingerprint)."""

    timestamp: datetime
    username: str | None
    fingerprint: str | None
    key_type: str | None


@dataclass(frozen=True, slots=True)
class Forward:
    """A direct-tcpip request: the client asking to tunnel through the honeypot."""

    timestamp: datetime
    dst_ip: str | None
    dst_port: int | None


@dataclass
class Session:
    id: str
    sensor: str
    src_ip: str
    start: datetime
    end: datetime
    protocol: str | None = None
    client_version: str | None = None
    hassh: str | None = None
    closed_duration: float | None = None
    logins: list[LoginAttempt] = field(default_factory=list)
    commands: list[Command] = field(default_factory=list)
    # Pieces of a command line that Cowrie didn't know (cowrie.command.failed). They're
    # parts of lines already in `commands`, so they're kept apart, not counted twice.
    unknown_commands: list[Command] = field(default_factory=list)
    downloads: list[Download] = field(default_factory=list)
    uploads: list[Upload] = field(default_factory=list)
    key_offers: list[KeyOffer] = field(default_factory=list)
    forwards: list[Forward] = field(default_factory=list)
    events: int = 0
    seen_connect: bool = False
    seen_close: bool = False
    # Events with this session id but another source address. Cowrie never writes that,
    # so it means a doctored or mixed-up log; kept as a count, not silently merged.
    src_ip_conflicts: int = 0

    @property
    def partial(self) -> bool:
        return not (self.seen_connect and self.seen_close)

    @property
    def logged_in(self) -> bool:
        return any(attempt.success for attempt in self.logins)

    @property
    def duration(self) -> float:
        """Cowrie's own figure when the close was seen, else first to last event."""
        if self.closed_duration is not None:
            return self.closed_duration
        return (self.end - self.start).total_seconds()


def _apply(session: Session, event: Event) -> None:
    kind, ts, text = event.eventid, event.timestamp, event.text
    session.events += 1
    session.start = min(session.start, ts)
    session.end = max(session.end, ts)

    if kind == "cowrie.session.connect":
        session.seen_connect = True
        session.protocol = session.protocol or text("protocol")
    elif kind == "cowrie.client.version":
        session.client_version = session.client_version or text("version")
    elif kind == "cowrie.client.kex":
        session.hassh = session.hassh or text("hassh")
    elif kind in ("cowrie.login.success", "cowrie.login.failed"):
        session.logins.append(
            LoginAttempt(
                ts,
                text("username") or "",
                text("password") or "",
                kind == "cowrie.login.success",
            )
        )
    elif kind in ("cowrie.command.input", "cowrie.command.failed"):
        command = Command(ts, text("input") or "", "input" in event.truncated)
        target = session.commands if kind == "cowrie.command.input" else session.unknown_commands
        target.append(command)
    elif kind == "cowrie.session.file_download":
        session.downloads.append(Download(ts, text("url"), text("shasum")))
    elif kind == "cowrie.session.file_download.failed":
        session.downloads.append(Download(ts, text("url"), None, failed=True))
    elif kind == "cowrie.session.file_upload":
        session.uploads.append(Upload(ts, text("filename"), text("shasum")))
    elif kind == "cowrie.client.fingerprint":
        session.key_offers.append(KeyOffer(ts, text("username"), text("fingerprint"), text("type")))
    elif kind == "cowrie.direct-tcpip.request":
        port = event.data.get("dst_port")
        session.forwards.append(
            Forward(ts, text("dst_ip"), port if isinstance(port, int) else None)
        )
    elif kind == "cowrie.session.closed":
        session.seen_close = True
        duration = event.data.get("duration")
        if isinstance(duration, float):
            session.closed_duration = duration


def build_sessions(events: Iterable[Event]) -> list[Session]:
    """Group events into sessions, oldest first.

    Events are put in time order inside each session first, so it doesn't matter which
    order the log files were read in. Sessions are keyed by sensor and session id: ids are
    random per connection, and the sensor keeps a rebuilt box's sessions apart.
    """
    grouped: dict[tuple[str, str], list[Event]] = {}
    for event in events:
        grouped.setdefault((event.sensor, event.session), []).append(event)

    sessions = []
    for (sensor, session_id), group in grouped.items():
        group.sort(key=lambda e: e.timestamp)  # stable: same-instant events keep file order
        # The connect event names the source when it was seen; otherwise the earliest
        # event does. A planted line with an earlier timestamp can't take over a session
        # whose connect is in the log.
        connects = [e for e in group if e.eventid == "cowrie.session.connect"]
        anchor = connects[0] if connects else group[0]
        kept = [e for e in group if e.src_ip == anchor.src_ip]
        # Times come only from kept events, so a planted line can't stretch the session.
        start = kept[0].timestamp
        session = Session(session_id, sensor, anchor.src_ip, start, start)
        session.src_ip_conflicts = len(group) - len(kept)
        for event in kept:
            _apply(session, event)
        sessions.append(session)

    sessions.sort(key=lambda s: (s.start, s.sensor, s.id))
    return sessions
