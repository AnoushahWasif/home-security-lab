"""Where a source address is: its network (AS number and name) and country, from an
offline table, so no attacker address is ever sent to a lookup service.

The table is iptoasn.com's ip2asn-combined.tsv (public domain): one range per line,
`start  end  asn  country  name`, tab-separated, IPv4 and IPv6. Download it into data/
(see the README); tests use a small synthetic table.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

_COUNTRY = re.compile(r"[A-Z]{2}")
MAX_NAME = 128


@dataclass(frozen=True, slots=True)
class Origin:
    asn: int
    country: str  # ISO 3166 two-letter code, or "??" when the table has none
    name: str  # the AS's name as registered: show through safe_text

    @property
    def label(self) -> str:
        return f"AS{self.asn} {self.name}"


IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def parse_range(line: str) -> tuple[IPAddress, IPAddress, Origin | None] | None:
    """One table line as (start, end, origin). The origin is None for unrouted space
    (AS 0). Malformed lines give None, so one bad line can't stop the load."""
    parts = line.rstrip("\r\n").split("\t")
    if len(parts) != 5:
        return None
    start_text, end_text, asn_text, country, name = parts
    try:
        start, end = ipaddress.ip_address(start_text), ipaddress.ip_address(end_text)
        asn = int(asn_text)
    except ValueError:
        return None
    if start.version != end.version or start > end or not 0 <= asn < 2**32:
        return None
    if asn == 0:
        return start, end, None
    country = country if _COUNTRY.fullmatch(country) else "??"
    return start, end, Origin(asn, country, name[:MAX_NAME])
