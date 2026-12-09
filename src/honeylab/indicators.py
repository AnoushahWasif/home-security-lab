"""Indicators of compromise per session: the SSH keys an attacker installed and the
files they fetched. Unlike command shapes, these are exact: two sessions installing the
same key are the same actor, whatever else differs."""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

from honeylab.rules import writes
from honeylab.sessions import Session
from honeylab.shell import commands_in

KEY_TYPES = (
    "ssh-rsa",
    "ssh-ed25519",
    "ssh-dss",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
)


def key_fingerprint(key_type: str, material: str) -> str | None:
    """The key's fingerprint as `ssh-keygen -lf` prints it (SHA256:<base64, no padding>),
    or None if the material isn't a well-formed key of that type. The type named inside
    the key blob must match the one written before it, so junk can't pass as a key."""
    try:
        blob = base64.b64decode(material, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(blob) < 4:
        return None
    (length,) = struct.unpack(">I", blob[:4])
    if blob[4 : 4 + length] != key_type.encode():
        return None
    digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"SHA256:{digest}"


@dataclass(frozen=True, slots=True)
class InstalledKey:
    timestamp: datetime
    key_type: str
    fingerprint: str
    comment: str  # attacker text: show through safe_text


_KEY_IN_TEXT = re.compile(
    r"\b("
    + "|".join(map(re.escape, KEY_TYPES))
    + r") ([A-Za-z0-9+/]{20,}={0,2})(?: ([^\s'\"]{1,64}))?"
)


def installed_keys(session: Session) -> list[InstalledKey]:
    """Keys in command lines that write to an authorized_keys file, once each."""
    found: dict[str, InstalledKey] = {}
    for line in session.commands:
        if not any("authorized_keys" in p for cmd in commands_in(line.input) for p in writes(cmd)):
            continue
        for match in _KEY_IN_TEXT.finditer(line.input):
            key_type, material, comment = match.group(1), match.group(2), match.group(3) or ""
            fingerprint = key_fingerprint(key_type, material)
            if fingerprint and fingerprint not in found:
                found[fingerprint] = InstalledKey(line.timestamp, key_type, fingerprint, comment)
    return list(found.values())


@dataclass(frozen=True, slots=True)
class Indicators:
    keys: tuple[InstalledKey, ...]
    # SHA-256 of every file the session fetched (download) or sent (upload) that Cowrie
    # saved. Failed fetches have no hash and aren't here.
    file_hashes: frozenset[str]


def indicators(session: Session) -> Indicators:
    hashes = {d.shasum for d in session.downloads if d.shasum}
    hashes |= {u.shasum for u in session.uploads if u.shasum}
    return Indicators(tuple(installed_keys(session)), frozenset(hashes))


@dataclass(frozen=True, slots=True)
class FileStats:
    shasum: str
    sessions: int
    sources: int  # distinct source addresses, counted but never listed
    first_seen: datetime
    last_seen: datetime
    urls: int  # distinct URLs it was fetched from
    hosts: int  # distinct hosts in those URLs: many hosts, one hash = a botnet's mirrors


def url_host(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:  # attacker text: "http://[::1/x" makes urlsplit raise
        return None


def file_stats(sessions: list[Session]) -> list[FileStats]:
    """Every downloaded file across sessions, most widely seen first."""
    seen: dict[str, dict] = {}
    for s in sessions:
        for d in s.downloads:
            if not d.shasum:
                continue
            entry = seen.setdefault(
                d.shasum, {"sessions": set(), "sources": set(), "times": [], "urls": set()}
            )
            entry["sessions"].add((s.sensor, s.id))
            entry["sources"].add(s.src_ip)
            entry["times"].append(d.timestamp)
            if d.url:
                entry["urls"].add(d.url)
    stats = [
        FileStats(
            shasum,
            len(e["sessions"]),
            len(e["sources"]),
            min(e["times"]),
            max(e["times"]),
            len(e["urls"]),
            len({url_host(u) for u in e["urls"]} - {None}),
        )
        for shasum, e in seen.items()
    ]
    return sorted(stats, key=lambda f: (-f.sessions, f.first_seen, f.shasum))
