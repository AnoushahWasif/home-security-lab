"""Plain-language summaries of incidents.

TemplateSummariser writes them from fixed sentences. Anything else that has `name` and
`summarise(incident) -> str` (a local model, say) can be passed to `summarise` instead.
Its output is untrusted, the same as attacker text: it's only used if it passes the
checks below, otherwise the template summary is used and the reason is kept.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from honeylab.events import safe_text
from honeylab.incident import Incident
from honeylab.redact import find_addresses

MAX_SUMMARY = 800
_TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_SHA256 = re.compile(r"\b[0-9a-fA-F]{64}\b")


class Summariser(Protocol):
    name: str

    def summarise(self, incident: Incident) -> str: ...


def _n(count: int, word: str, plural: str | None = None) -> str:
    return f"{count} {word if count == 1 else plural or word + 's'}"


def _names(names: tuple[str, ...], others: int) -> str:
    listed = ", ".join(f'"{name}"' for name in names)
    return listed + (f" and {others} more" if others else "")


class TemplateSummariser:
    name = "template"

    def summarise(self, incident: Incident) -> str:
        i = incident
        protocol = (i.protocol or "unknown protocol").upper()
        parts = [f"{protocol} session on {i.start:%Y-%m-%d at %H:%M} UTC, {i.duration:.0f}s."]
        if not i.login_tries:
            parts.append("It connected but never tried a login.")
        else:
            names = _names(i.usernames, i.other_usernames)
            tried = f"It tried {_n(i.login_tries, 'login')} as {names}"
            if i.accepted_as is None:
                parts.append(f"{tried}; none worked.")
            else:
                parts.append(f'{tried}; got in as "{i.accepted_as}".')
        if i.commands:
            parts.append(f"It ran {_n(i.commands, 'command')}.")
        if i.files:
            where = f" from {_names(i.hosts, i.other_hosts)}" if i.hosts else ""
            parts.append(f"It fetched or sent {_n(len(i.files), 'file')}{where}.")
        if i.failed_downloads:
            parts.append(f"{_n(i.failed_downloads, 'download')} failed.")
        if i.keys:
            parts.append(f"It installed {_n(len(i.keys), 'SSH key')} for later access.")
        if i.techniques:
            names = "; ".join(f"{t.id} {t.name}" for t in i.techniques)
            parts.append(f"ATT&CK: {names}.")
        if i.campaign:
            others = i.campaign_sessions - 1
            parts.append(f"Part of campaign {i.campaign}, with {_n(others, 'other session')}.")
        if i.partial:
            parts.append("Only part of the session is in the logs.")
        return " ".join(parts)


def problems(text: object, incident: Incident) -> list[str]:
    """Why a summary can't be used; empty if it can."""
    if not isinstance(text, str) or not text.strip():
        return ["empty or not text"]
    found = []
    if len(text) > MAX_SUMMARY:
        found.append(f"longer than {MAX_SUMMARY} characters")
    if safe_text(text, MAX_SUMMARY) != text[:MAX_SUMMARY]:
        found.append("control or invisible characters")
    if find_addresses(text):
        found.append("a live address")
    known = {t.id for t in incident.techniques}
    if made_up := sorted(set(_TECHNIQUE_ID.findall(text)) - known):
        found.append(f"techniques not in the incident: {', '.join(made_up)}")
    if any(h.lower() not in incident.files for h in _SHA256.findall(text)):
        found.append("a file hash not in the incident")
    return found


@dataclass(frozen=True, slots=True)
class Summary:
    text: str
    by: str  # name of the summariser whose text this is
    rejected: tuple[str, ...] = ()  # why the chosen summariser's text wasn't used


TEMPLATE = TemplateSummariser()


def summarise(incident: Incident, summariser: Summariser = TEMPLATE) -> Summary:
    if summariser is TEMPLATE:
        return Summary(TEMPLATE.summarise(incident), TEMPLATE.name)
    try:
        text = summariser.summarise(incident)
    except Exception as error:  # noqa: BLE001  a summariser failing must not stop the run
        reasons = [f"failed: {type(error).__name__}"]
    else:
        reasons = problems(text, incident)
        if not reasons:
            return Summary(text, safe_text(summariser.name, 40))
    return Summary(TEMPLATE.summarise(incident), TEMPLATE.name, tuple(reasons))
