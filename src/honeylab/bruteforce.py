"""Brute force spread over many connections from one source.

Most bots try one or two passwords per connection, then reconnect. Per session that looks
like nothing; per source it's thousands of guesses. This counts each source's logins
across all its sessions and reports guessing (one username, many passwords) and spraying
(one password, many usernames) when they span more than one connection.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from honeylab.sessions import Session

SOURCE_MIN_PASSWORDS = 5  # per username, across the source's connections
SOURCE_MIN_USERS = 5  # per password, across the source's connections


@dataclass(frozen=True, slots=True)
class SourceFinding:
    technique_id: str  # "T1110.001" or "T1110.003"
    subject: str  # the username guessed, or the password sprayed (attacker text)
    distinct: int  # passwords tried for that user, or users tried with that password
    attempts: int
    connections: int
    first: datetime
    last: datetime
    sessions: frozenset[tuple[str, str]]  # (sensor, id) of the sessions involved

    def describe(self) -> str:
        what = "passwords for" if self.technique_id == "T1110.001" else "usernames with password"
        return (
            f"{self.distinct} {what} {self.subject} over {self.connections} connections "
            f"from this source, {self.first:%Y-%m-%d %H:%M} to {self.last:%Y-%m-%d %H:%M} UTC"
        )


def source_findings(sessions: Iterable[Session]) -> list[SourceFinding]:
    """Guessing and spraying per source address, when spread over 2+ connections."""
    by_source: dict[str, list[Session]] = defaultdict(list)
    for s in sessions:
        by_source[s.src_ip].append(s)
    findings = []
    for group in by_source.values():
        attempts = [(s, a) for s in group for a in s.logins]
        for technique_id, key, other, minimum in (
            ("T1110.001", "username", "password", SOURCE_MIN_PASSWORDS),
            ("T1110.003", "password", "username", SOURCE_MIN_USERS),
        ):
            buckets = defaultdict(list)
            for s, a in attempts:
                buckets[getattr(a, key)].append((s, a))
            for subject, tries in buckets.items():
                distinct = len({getattr(a, other) for _, a in tries})
                involved = frozenset((s.sensor, s.id) for s, _ in tries)
                if distinct >= minimum and len(involved) >= 2:
                    times = [a.timestamp for _, a in tries]
                    findings.append(
                        SourceFinding(
                            technique_id, subject, distinct, len(tries), len(involved),
                            min(times), max(times), involved,
                        )
                    )  # fmt: skip
    return sorted(findings, key=lambda f: (f.first, f.technique_id, f.subject))
