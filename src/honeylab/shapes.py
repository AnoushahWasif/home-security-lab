"""Command shapes: a session's commands with the parts that vary between bots removed.

Thousands of infected machines run the same script, each with its own download server,
temp file names and random strings. Replacing those with placeholders leaves the script's
shape, which is the same across the botnet and can link its sessions into one campaign.
"""

from __future__ import annotations

import ipaddress
import re

# Order matters: URLs first (they contain hosts and IPs), then bare addresses.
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


def normalise(line: str) -> str:
    """One command line with its variable parts replaced by placeholders."""
    line = _URL.sub("<url>", line)
    line = _IPV4.sub("<ip>", line)
    line = _IPV6_CANDIDATE.sub(_ipv6, line)
    return " ".join(line.split())
