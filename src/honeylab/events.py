"""Parse Cowrie's JSON log lines into typed, size-capped events.

Everything in these logs was chosen by an attacker: usernames, passwords, commands, URLs,
even the SSH client version. A box that was broken into could write anything to its own
log too. So parsing is strict (one JSON object per line, no NaN, no duplicate keys), every
field is type-checked and capped, and nothing is trusted to be printable. Text is kept as
sent (it's evidence) and only made safe when shown, by `safe_text`.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

MAX_LINE_BYTES = 64 * 1024
TRUNCATED = "…[truncated]"

_EVENTID = re.compile(r"cowrie\.[a-z0-9_.-]{1,64}")
_SESSION = re.compile(r"[0-9a-f]{8,32}")
_SENSOR = re.compile(r"[A-Za-z0-9._-]{0,64}")
_PATTERNS = {"sha256": re.compile(r"[0-9a-f]{64}"), "hassh": re.compile(r"[0-9a-f]{32}")}

# Fields kept per event type: name -> (kind, cap). "text" is capped in characters, "int"
# is range-checked. Anything else in the line is dropped: unknown fields are noise at best
# and attacker-shaped at worst.
_PORT = ("int", 65535)
_LOGIN = {"username": ("text", 256), "password": ("text", 256)}
_COMMAND = {"input": ("text", 4096)}
FIELDS: dict[str, dict[str, tuple[str, int]]] = {
    "cowrie.session.connect": {"protocol": ("text", 16), "src_port": _PORT, "dst_port": _PORT},
    "cowrie.client.version": {"version": ("text", 256)},
    "cowrie.client.kex": {"hassh": ("hassh", 32)},
    "cowrie.client.fingerprint": {
        "username": ("text", 256),
        "fingerprint": ("text", 128),
        "type": ("text", 64),
        "key": ("text", 8192),
    },
    "cowrie.login.success": _LOGIN,
    "cowrie.login.failed": _LOGIN,
    "cowrie.command.input": _COMMAND,
    "cowrie.command.failed": _COMMAND,
    "cowrie.session.file_download": {
        "url": ("text", 2048),
        "shasum": ("sha256", 64),
        "outfile": ("text", 512),
    },
    "cowrie.session.file_download.failed": {"url": ("text", 2048)},
    "cowrie.session.file_upload": {"filename": ("text", 512), "shasum": ("sha256", 64)},
    "cowrie.direct-tcpip.request": {"dst_ip": ("text", 64), "dst_port": _PORT},
    "cowrie.session.closed": {"duration": ("seconds", 0)},
}


class EventError(ValueError):
    """A line that can't be trusted as an event. The message is a fixed reason: it never
    echoes the line, so it's safe to print and to count by."""


@dataclass(frozen=True, slots=True)
class Event:
    eventid: str
    timestamp: datetime
    session: str
    src_ip: str
    # Cowrie's hostname setting. Kept so sessions from a rebuilt box can be told apart.
    sensor: str = ""
    data: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    # Text fields cut to their cap, so a rule never mistakes a cut command for the whole.
    truncated: frozenset[str] = frozenset()

    def text(self, name: str) -> str | None:
        value = self.data.get(name)
        return value if isinstance(value, str) else None


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    # A second "eventid" or "input" could hide what a naive reader sees first.
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise EventError("duplicate key")
        out[key] = value
    return out


def _no_constants(name: str) -> Any:
    raise EventError("NaN or Infinity in JSON")


def _clean_text(value: str) -> str:
    # JSON can carry lone surrogates ("\ud800"): valid Python strs that can't be encoded,
    # so they'd crash whatever writes them later. Each becomes U+FFFD.
    if any("\ud800" <= ch <= "\udfff" for ch in value):
        value = value.encode("utf-16", "surrogatepass").decode("utf-16", "replace")
    return value


def _field(name: str, kind: str, cap: int, raw: Any) -> tuple[Any, bool]:
    if kind == "text":
        if not isinstance(raw, str):
            raise EventError(f"{name} is not a string")
        value = _clean_text(raw)
        if len(value) > cap:
            return value[:cap] + TRUNCATED, True
        return value, False
    if kind == "int":
        if isinstance(raw, bool) or not isinstance(raw, int) or not 0 <= raw <= cap:
            raise EventError(f"{name} is not an integer in range")
        return raw, False
    if kind == "seconds":
        if isinstance(raw, str) and len(raw) <= 32:  # some Cowrie versions write a string
            try:
                raw = float(raw)
            except ValueError:
                raise EventError(f"{name} is not a duration") from None
        if isinstance(raw, bool) or not isinstance(raw, int | float) or not 0 <= raw < 1e7:
            raise EventError(f"{name} is not a duration")
        return float(raw), False
    if not isinstance(raw, str) or not _PATTERNS[kind].fullmatch(raw):
        raise EventError(f"{name} is not a {kind}")
    return raw, False


def _timestamp(raw: Any) -> datetime:
    if not isinstance(raw, str) or len(raw) > 40:
        raise EventError("timestamp is not a string")
    try:
        ts = datetime.fromisoformat(raw)
    except ValueError:
        raise EventError("timestamp is not ISO 8601") from None
    if ts.tzinfo is None:
        raise EventError("timestamp has no time zone")
    return ts.astimezone(UTC)


def _src_ip(raw: Any) -> str:
    try:
        if not isinstance(raw, str) or len(raw) > 64:
            raise ValueError
        return str(ipaddress.ip_address(raw))
    except ValueError:
        raise EventError("missing or malformed src_ip") from None


def parse_line(line: str | bytes) -> Event:
    """One Cowrie JSON line to an Event, or EventError saying why not."""
    raw = line.encode("utf-8", "surrogatepass") if isinstance(line, str) else line
    if len(raw) > MAX_LINE_BYTES:
        raise EventError("line too long")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise EventError("line is not valid UTF-8") from None
    try:
        obj = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except json.JSONDecodeError:
        raise EventError("line is not valid JSON") from None
    except RecursionError:
        raise EventError("line is nested too deeply") from None
    if not isinstance(obj, dict):
        raise EventError("line is not a JSON object")

    eventid = obj.get("eventid")
    if not isinstance(eventid, str) or not _EVENTID.fullmatch(eventid):
        raise EventError("missing or malformed eventid")
    session = obj.get("session")
    if not isinstance(session, str) or not _SESSION.fullmatch(session):
        raise EventError("missing or malformed session id")
    sensor = obj.get("sensor", "")
    if not isinstance(sensor, str) or not _SENSOR.fullmatch(sensor):
        raise EventError("malformed sensor")
    timestamp = _timestamp(obj.get("timestamp"))
    src_ip = _src_ip(obj.get("src_ip"))

    data: dict[str, Any] = {}
    truncated: set[str] = set()
    for name, (kind, cap) in FIELDS.get(eventid, {}).items():
        if obj.get(name) is None:
            continue
        data[name], cut = _field(name, kind, cap, obj[name])
        if cut:
            truncated.add(name)

    return Event(
        eventid=eventid,
        timestamp=timestamp,
        session=session,
        src_ip=src_ip,
        sensor=sensor,
        data=MappingProxyType(data),
        truncated=frozenset(truncated),
    )


@dataclass
class ParseStats:
    lines: int = 0
    events: int = 0
    blank: int = 0
    rejected: dict[str, int] = field(default_factory=dict)  # fixed reason -> count

    @property
    def rejected_total(self) -> int:
        return sum(self.rejected.values())


def parse_lines(lines: Iterable[str | bytes], stats: ParseStats | None = None) -> Iterator[Event]:
    """Parse many lines, skipping and counting the bad ones instead of stopping: one
    hostile line must not hide the rest of the day's log."""
    stats = stats if stats is not None else ParseStats()
    for line in lines:
        stats.lines += 1
        line = line.rstrip("\r\n") if isinstance(line, str) else line.rstrip(b"\r\n")
        if not line.strip():
            stats.blank += 1
            continue
        try:
            event = parse_line(line)
        except EventError as exc:
            stats.rejected[str(exc)] = stats.rejected.get(str(exc), 0) + 1
            continue
        stats.events += 1
        yield event


# C0 and C1 controls (ANSI escapes start with \x1b or \x9b), zero-width and bidi overrides
# (which can make a command read differently from what runs), line/paragraph separators.
_UNSAFE = re.compile(r"[\\\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")


def _escape(match: re.Match[str]) -> str:
    char = match.group()
    if char == "\\":
        return "\\\\"  # a typed backslash is doubled, so typed "\\x1b" can't pose as an escape
    code = ord(char)
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def safe_text(value: str, limit: int = 200) -> str:
    """Attacker text made safe to print: unsafe characters shown as \\xNN or \\uNNNN, so an
    escape sequence can't drive the terminal, then cut to `limit` characters. A typed
    backslash is shown doubled, so every single backslash in the output starts an escape
    added here, and nothing the attacker typed can look like one."""
    shown = _UNSAFE.sub(_escape, _clean_text(value))
    return shown if len(shown) <= limit else shown[:limit] + "…"
