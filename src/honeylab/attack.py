"""MITRE ATT&CK tags for sessions, by rule, each with the evidence that triggered it.

A tag you can check beats a model's guess: every tag names the login, command or download
behind it, so anyone can open the session and see why. Rules are small functions over a
`View` of the session (its commands already split into simple commands) that return the
evidence they found; no evidence, no tag.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
from functools import cached_property

from honeylab.sessions import Command, Session
from honeylab.shell import SimpleCommand, commands_in

MAX_EVIDENCE = 5  # shown per tag; the total is still counted


@dataclass(frozen=True, slots=True)
class Technique:
    id: str
    name: str

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"


@dataclass(frozen=True, slots=True)
class Evidence:
    timestamp: datetime
    kind: str  # "login", "command" or "download"
    detail: str  # attacker text, unescaped: show it through safe_text


@dataclass(frozen=True, slots=True)
class Tag:
    technique: Technique
    evidence: tuple[Evidence, ...]  # the first MAX_EVIDENCE, oldest first
    total: int  # all evidence found, including what isn't kept


@dataclass
class View:
    """A session as the rules see it."""

    session: Session

    @cached_property
    def simple(self) -> list[tuple[Command, SimpleCommand]]:
        """Each simple command with the command line it came from, in time order."""
        return [(line, cmd) for line in self.session.commands for cmd in commands_in(line.input)]


Rule = Callable[[View], Iterable[Evidence]]
RULES: list[tuple[Technique, Rule]] = []


def rule(technique_id: str, name: str) -> Callable[[Rule], Rule]:
    """Register a rule for one technique. Several rules may share a technique."""

    def register(fn: Rule) -> Rule:
        RULES.append((Technique(technique_id, name), fn))
        return fn

    return register


def tag_session(
    session: Session,
    rules: list[tuple[Technique, Rule]] | None = None,
    extra: dict[Technique, list[Evidence]] | None = None,
) -> list[Tag]:
    """Every technique with evidence in the session, by technique id. `extra` adds
    evidence found outside the session (see tag_sessions)."""
    import honeylab.rules  # noqa: F401  (registers the rules; imported here to avoid a cycle)

    view = View(session)
    found: dict[Technique, list[Evidence]] = {t: list(e) for t, e in (extra or {}).items()}
    for technique, fn in RULES if rules is None else rules:
        evidence = list(fn(view))
        if evidence:
            found.setdefault(technique, []).extend(evidence)
    tags = []
    for technique, evidence in found.items():
        unique = sorted(set(evidence), key=lambda e: (e.timestamp, e.kind, e.detail))
        tags.append(Tag(technique, tuple(unique[:MAX_EVIDENCE]), len(unique)))
    return sorted(tags, key=lambda t: t.technique.id)


def tag_sessions(sessions: list[Session]) -> list[list[Tag]]:
    """Tags for each session, read together: on top of each session's own evidence, a
    source's guessing or spraying across connections (honeylab.bruteforce) is evidence
    in every session it involved."""
    from honeylab.bruteforce import source_findings

    names = {
        "T1110.001": "Brute Force: Password Guessing",
        "T1110.003": "Brute Force: Password Spraying",
    }
    extra: dict[tuple[str, str], dict[Technique, list[Evidence]]] = {}
    for finding in source_findings(sessions):
        technique = Technique(finding.technique_id, names[finding.technique_id])
        evidence = Evidence(finding.first, "source", finding.describe())
        for key in finding.sessions:
            extra.setdefault(key, {}).setdefault(technique, []).append(evidence)
    return [tag_session(s, extra=extra.get((s.sensor, s.id))) for s in sessions]
