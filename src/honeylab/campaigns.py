"""Campaigns: sessions from many sources that are the same operation.

Sessions are linked when they share an installed SSH key, a downloaded file, or a
non-trivial command shape; links chain, so A~B and B~C put all three together. The client
fingerprint (HASSH and version) is reported but never links on its own: one Go SSH
library is shared by whole unrelated botnets.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime

from honeylab.indicators import indicators
from honeylab.sessions import Session
from honeylab.shapes import session_shape

# Link kinds, strongest first: a key is chosen by one operator, a file hash is shared by
# whoever distributes that build, a shape by anyone running that script.
KEY, FILE, SHAPE = "key", "file", "shape"


def links(session: Session) -> set[tuple[str, str]]:
    """What the session can be linked by: (kind, value) pairs."""
    found = indicators(session)
    out = {(KEY, k.fingerprint) for k in found.keys} | {(FILE, h) for h in found.file_hashes}
    shape = session_shape(session)
    if not shape.trivial:
        out.add((SHAPE, shape.digest))
    return out


class _UnionFind:
    def __init__(self, n: int) -> None:
        self.parent = list(range(n))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]  # path halving
            i = self.parent[i]
        return i

    def union(self, a: int, b: int) -> None:
        self.parent[self.find(a)] = self.find(b)


@dataclass
class Group:
    sessions: list[Session]
    links: set[tuple[str, str]]  # everything shared by at least two of its sessions


def group_sessions(sessions: Iterable[Session]) -> list[Group]:
    """Sessions grouped by shared links. Sessions with no links, or whose links nobody
    else shares, are left out: a campaign needs at least two sessions."""
    sessions = list(sessions)
    per_session = [links(s) for s in sessions]
    first_with: dict[tuple[str, str], int] = {}
    shared: set[tuple[str, str]] = set()
    uf = _UnionFind(len(sessions))
    for i, found in enumerate(per_session):
        for link in found:
            if link in first_with:
                uf.union(i, first_with[link])
                shared.add(link)
            else:
                first_with[link] = i
    members: dict[int, list[int]] = {}
    for i in range(len(sessions)):
        members.setdefault(uf.find(i), []).append(i)
    groups = []
    for indexes in members.values():
        if len(indexes) < 2:
            continue
        group_links = set().union(*(per_session[i] for i in indexes)) & shared
        groups.append(Group([sessions[i] for i in indexes], group_links))
    return groups


_STRENGTH = {KEY: 0, FILE: 1, SHAPE: 2}


@dataclass
class Campaign:
    id: str
    anchor: tuple[str, str]  # the link the id is made from
    sessions: list[Session]  # oldest first
    links: set[tuple[str, str]]

    @property
    def sources(self) -> int:
        return len({s.src_ip for s in self.sessions})

    @property
    def first_seen(self) -> datetime:
        return self.sessions[0].start

    @property
    def last_seen(self) -> datetime:
        return max(s.end for s in self.sessions)


def _campaign_id(kind: str, value: str) -> str:
    return f"{kind[0].upper()}-" + hashlib.sha256(f"{kind}:{value}".encode()).hexdigest()[:8]


def find_campaigns(sessions: Iterable[Session]) -> list[Campaign]:
    """Campaigns, most sessions first. Each id comes from the campaign's strongest link
    (key, then file, then shape), the earliest seen of those, so it stays the same as new
    sessions join, unless two campaigns merge, when the older anchor wins."""
    found = []
    for group in group_sessions(sessions):
        members = sorted(group.sessions, key=lambda s: (s.start, s.sensor, s.id))
        first_seen = {}
        for s in members:
            for link in links(s) & group.links:
                first_seen.setdefault(link, s.start)
        anchor = min(group.links, key=lambda link: (_STRENGTH[link[0]], first_seen[link], link[1]))
        found.append(Campaign(_campaign_id(*anchor), anchor, members, group.links))
    return sorted(found, key=lambda c: (-len(c.sessions), c.first_seen, c.id))
