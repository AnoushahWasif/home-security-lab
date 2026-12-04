"""Patterns for URLs and IP addresses in attacker text, shared by command shapes,
redaction and the no-address guard, so all three agree on what an address is."""

from __future__ import annotations

import ipaddress
import re

URL = re.compile(r"\b(?:https?|ftp|tftp)://[^\s'\"`;|&<>)]+", re.IGNORECASE)
# A dotted quad, with an optional port. Octets aren't range-checked here: "999.1.1.1"
# isn't an address, but masking it costs nothing and checking would let odd forms by.
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b")
# Anything made of hex digits and colons is a candidate; is_ipv6 decides, so times like
# 10:30:15 aren't taken for addresses.
# A dot right after the address only ends it when no digit follows: "2001:db8::42." at the
# end of a sentence is an address, the "::ffff:198" in "::ffff:198.51.100.1" is not.
IPV6_CANDIDATE = re.compile(r"(?<![\w:.])[0-9a-f]*:[0-9a-f:]+(?![\w:]|\.\d)", re.IGNORECASE)


def is_ipv6(text: str) -> bool:
    try:
        ipaddress.IPv6Address(text)
    except ValueError:
        return False
    return True
