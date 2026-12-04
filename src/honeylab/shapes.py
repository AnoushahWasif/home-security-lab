"""Command shapes: a session's commands with the parts that vary between bots removed.

Thousands of infected machines run the same script, each with its own download server,
temp file names and random strings. Replacing those with placeholders leaves the script's
shape, which is the same across the botnet and can link its sessions into one campaign.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass

from honeylab.sessions import Session

# URLs before bare addresses: a URL contains a host or an IP, and is replaced whole.
_URL = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"`;|&<>)]+", re.IGNORECASE)
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
# Anything made of hex digits and colons is a candidate; only real IPv6 addresses (checked
# by ipaddress) are replaced, so times like 10:30:15 survive.
_IPV6_CANDIDATE = re.compile(r"(?<![\w:.])[0-9a-f]*:[0-9a-f:]+(?![\w:.])", re.IGNORECASE)


def _ipv6(match: re.Match[str]) -> str:
    try:
        ipaddress.IPv6Address(match.group())
    except ValueError:
        return match.group()
    return "<ip>"


# A file under a scratch directory: bots name it per run (/tmp/.x8f2, /dev/shm/kworker).
_TEMP = re.compile(r"(?P<dir>/(?:tmp|var/tmp|dev/shm|run/shm))/[^\s'\"`;|&<>)]+")
# Random-looking words: long hex, or long mixed letters and digits (wallets, tokens).
_HEX = re.compile(r"\b[0-9a-f]{12,}\b", re.IGNORECASE)
_RANDOM = re.compile(r"\b(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{16,}\b")
_NUMBER = re.compile(r"\b\d{4,}\b")


# An SSH public key: the type and comment stay (the comment is often a campaign's
# signature, like "mdrfckr"), the key material goes. Runs first: base64 holds "/" and "+",
# which the other patterns would cut into pieces.
_KEY = re.compile(r"\b(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d{3}) [A-Za-z0-9+/]{20,}={0,2}")


def normalise(line: str) -> str:
    """One command line with its variable parts replaced by placeholders."""
    line = _KEY.sub(r"\1 <key>", line)
    line = _URL.sub("<url>", line)
    line = _IPV4.sub("<ip>", line)
    line = _IPV6_CANDIDATE.sub(_ipv6, line)
    line = _TEMP.sub(r"\g<dir>/<name>", line)
    line = _HEX.sub("<hex>", line)
    line = _RANDOM.sub("<rand>", line)
    line = _NUMBER.sub("<n>", line)
    return " ".join(line.split())


# A shape this small says nothing about who ran it: `exit`, `ls`, one short command.
MIN_SHAPE_LINES = 2
MIN_SHAPE_CHARS = 30


@dataclass(frozen=True, slots=True)
class Shape:
    lines: tuple[str, ...]

    @property
    def trivial(self) -> bool:
        """Too small to link sessions on its own."""
        distinct = set(self.lines)
        return len(distinct) < MIN_SHAPE_LINES and sum(map(len, distinct)) < MIN_SHAPE_CHARS

    @property
    def digest(self) -> str:
        """A short, stable name for the shape."""
        return hashlib.sha256("\n".join(self.lines).encode("utf-8", "replace")).hexdigest()[:12]


def session_shape(session: Session) -> Shape:
    """The session's command lines, normalised, in the order they were sent."""
    return Shape(tuple(normalise(c.input) for c in session.commands))
