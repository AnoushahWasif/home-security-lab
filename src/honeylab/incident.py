"""What a summary is allowed to know about one session.

A summariser (the templates now, maybe a local model later) gets an Incident and nothing
else. There is no source address in it, and every piece of attacker text has already
been defanged and cut to length, so a summariser can't leak what it was never given.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime

from honeylab.attack import Tag, Technique, tag_sessions
from honeylab.campaigns import Campaign, find_campaigns
from honeylab.events import safe_text
from honeylab.indicators import installed_keys, url_host
from honeylab.redact import defang, defang_host
from honeylab.sessions import Session

MAX_NAMES = 3  # usernames and hosts listed by name; the rest are only counted
NAME_LIMIT = 40


def shown(text: str, limit: int = NAME_LIMIT) -> str:
    """Attacker text as an Incident holds it: defanged, escaped, capped."""
    return safe_text(defang(text), limit)


@dataclass(frozen=True, slots=True)
class Incident:
    id: str
    start: datetime
    duration: float
    protocol: str | None
    partial: bool
    login_tries: int
    accepted_as: str | None  # username of the first accepted login
    usernames: tuple[str, ...]  # most tried first
    other_usernames: int  # distinct usernames beyond those listed
    commands: int
    techniques: tuple[Technique, ...]
    files: tuple[str, ...]  # SHA-256 of files fetched or sent, first seen first
    failed_downloads: int
    hosts: tuple[str, ...]  # download hosts, defanged
    other_hosts: int
    keys: tuple[str, ...]  # fingerprints of SSH keys it installed
    campaign: str | None
    campaign_sessions: int  # sessions in that campaign, this one included; 0 without one


def _top(counts: Counter[str]) -> tuple[tuple[str, ...], int]:
    names = [name for name, _ in counts.most_common()]  # ties keep first-seen order
    return tuple(names[:MAX_NAMES]), max(len(names) - MAX_NAMES, 0)


def incident(session: Session, tags: list[Tag], campaign: Campaign | None = None) -> Incident:
    usernames, other_usernames = _top(Counter(shown(a.username) for a in session.logins))
    accepted = next((a.username for a in session.logins if a.success), None)
    hosts = Counter(
        safe_text(defang_host(host), NAME_LIMIT)
        for d in session.downloads
        if d.url and (host := url_host(d.url))
    )
    listed_hosts, other_hosts = _top(hosts)
    files = [d.shasum for d in session.downloads if d.shasum]
    files += [u.shasum for u in session.uploads if u.shasum]
    return Incident(
        id=safe_text(session.id),
        start=session.start,
        duration=session.duration,
        protocol=safe_text(session.protocol, 16) if session.protocol else None,
        partial=session.partial,
        login_tries=len(session.logins),
        accepted_as=shown(accepted) if accepted is not None else None,
        usernames=usernames,
        other_usernames=other_usernames,
        commands=len(session.commands),
        techniques=tuple(tag.technique for tag in tags),
        files=tuple(dict.fromkeys(files)),
        failed_downloads=sum(d.failed for d in session.downloads),
        hosts=listed_hosts,
        other_hosts=other_hosts,
        keys=tuple(key.fingerprint for key in installed_keys(session)),
        campaign=campaign.id if campaign else None,
        campaign_sessions=len(campaign.sessions) if campaign else 0,
    )


def build_incidents(sessions: list[Session]) -> list[Incident]:
    """One Incident per session, in the same order. Tags and campaigns are worked out over
    all the sessions together, so per-source guessing and shared campaigns count."""
    campaign_of = {id(s): c for c in find_campaigns(sessions) for s in c.sessions}
    return [
        incident(s, tags, campaign_of.get(id(s)))
        for s, tags in zip(sessions, tag_sessions(sessions), strict=True)
    ]
