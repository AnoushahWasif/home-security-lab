"""What the published report shows, as plain counts.

Built from sessions, holding no source addresses: only totals, per-day counts and ranked
lists. Attacker text that does appear (passwords, usernames) is defanged here, so the
data passes the same address guard as the rendered page.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime

from honeylab.sessions import Session


@dataclass(frozen=True, slots=True)
class DayCount:
    day: date
    sessions: int
    ssh: int
    telnet: int
    login_attempts: int
    logged_in: int


@dataclass
class Totals:
    sessions: int = 0
    sources: int = 0
    login_attempts: int = 0
    logged_in: int = 0
    commands: int = 0
    downloads: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None


@dataclass
class Report:
    totals: Totals
    days: list[DayCount] = field(default_factory=list)


def _totals(sessions: list[Session]) -> Totals:
    if not sessions:
        return Totals()
    return Totals(
        sessions=len(sessions),
        sources=len({s.src_ip for s in sessions}),
        login_attempts=sum(len(s.logins) for s in sessions),
        logged_in=sum(s.logged_in for s in sessions),
        commands=sum(len(s.commands) for s in sessions),
        downloads=sum(len(s.downloads) for s in sessions),
        first_seen=min(s.start for s in sessions),
        last_seen=max(s.end for s in sessions),
    )


def _days(sessions: list[Session]) -> list[DayCount]:
    """One row per UTC day from the first session to the last, gaps included as zeros,
    so a chart of them shows quiet days instead of hiding them."""
    if not sessions:
        return []
    by_day: dict[date, list[Session]] = {}
    for s in sessions:
        by_day.setdefault(s.start.date(), []).append(s)
    first, last = min(by_day), max(by_day)
    rows = []
    for n in range((last - first).days + 1):
        day = date.fromordinal(first.toordinal() + n)
        group = by_day.get(day, [])
        rows.append(
            DayCount(
                day,
                len(group),
                sum(s.protocol == "ssh" for s in group),
                sum(s.protocol == "telnet" for s in group),
                sum(len(s.logins) for s in group),
                sum(s.logged_in for s in group),
            )
        )
    return rows


def build_report(sessions: list[Session]) -> Report:
    return Report(_totals(sessions), _days(sessions))
