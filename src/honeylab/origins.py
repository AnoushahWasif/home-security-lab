"""Where a source address is: its network (AS number and name) and country, from an
offline table, so no attacker address is ever sent to a lookup service.

The table is iptoasn.com's ip2asn-combined.tsv (public domain): one range per line,
`start  end  asn  country  name`, tab-separated, IPv4 and IPv6. Download it into data/
(see the README); tests use a small synthetic table.
"""

from __future__ import annotations

import gzip
import ipaddress
import os
import re
import zlib
from bisect import bisect_right
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from honeylab.sessions import Session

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


class OriginTable:
    """Address ranges sorted by start, one list per IP version, searched by bisection."""

    def __init__(self, ranges: Iterable[tuple[IPAddress, IPAddress, Origin | None]]) -> None:
        by_version: dict[int, list[tuple[int, int, Origin | None]]] = {4: [], 6: []}
        for start, end, origin in ranges:
            by_version[start.version].append((int(start), int(end), origin))
        for rows in by_version.values():
            rows.sort(key=lambda r: r[0])
        self._rows = by_version
        self._starts = {v: [r[0] for r in rows] for v, rows in by_version.items()}

    def __len__(self) -> int:
        return sum(map(len, self._rows.values()))

    def lookup(self, address: str) -> Origin | None:
        """The origin of an address, or None if it's unrouted, not in the table, or not
        an address at all."""
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None
        if ip.version == 6 and ip.ipv4_mapped:  # ::ffff:1.2.3.4 is an IPv4 client
            ip = ip.ipv4_mapped
        value, rows = int(ip), self._rows[ip.version]
        i = bisect_right(self._starts[ip.version], value) - 1
        if i < 0 or value > rows[i][1]:
            return None
        return rows[i][2]


MAX_TABLE_BYTES = 256 * 1024 * 1024  # decompressed; the real table is about 30 MB
MAX_TABLE_LINE = 1024


@dataclass
class LoadStats:
    lines: int = 0
    skipped: int = 0


class TableError(ValueError):
    """The table file can't be used: missing, too big, or nothing usable in it."""


def load_table(path: Path, stats: LoadStats | None = None) -> OriginTable:
    """Read an iptoasn table, plain or gzipped (detected by content)."""
    stats = stats if stats is not None else LoadStats()
    try:
        with path.open("rb") as probe:
            gzipped = probe.read(2) == b"\x1f\x8b"
        opener = gzip.open if gzipped else open
        ranges = []
        read = 0
        with opener(path, "rb") as stream:
            while line := stream.readline(MAX_TABLE_LINE + 1):
                read += len(line)
                if read > MAX_TABLE_BYTES:
                    raise TableError(f"{path.name} is over {MAX_TABLE_BYTES // 2**20} MB")
                stats.lines += 1
                parsed = (
                    parse_range(line.decode("utf-8", "replace"))
                    if len(line) <= MAX_TABLE_LINE
                    else None
                )
                if parsed is None:
                    stats.skipped += 1
                    # Drop the rest of an over-long line in capped pieces, counted.
                    while len(line) > MAX_TABLE_LINE and not line.endswith(b"\n"):
                        line = stream.readline(MAX_TABLE_LINE + 1)
                        read += len(line)
                        if read > MAX_TABLE_BYTES:
                            raise TableError(f"{path.name} is over {MAX_TABLE_BYTES // 2**20} MB")
                    continue
                ranges.append(parsed)
    except (OSError, EOFError, zlib.error) as exc:
        raise TableError(f"can't read {path.name}: {exc.__class__.__name__}") from None
    if not ranges:
        raise TableError(f"{path.name} has no usable ranges")
    return OriginTable(ranges)


DEFAULT_TABLE = Path("data") / "ip2asn-combined.tsv.gz"
TABLE_ENV = "HONEYLAB_ASN_TABLE"


def table_path(explicit: Path | None = None) -> Path | None:
    """Where the table is: the given path, else $HONEYLAB_ASN_TABLE, else
    data/ip2asn-combined.tsv.gz if it exists. None when there's no table to use."""
    if explicit is not None:
        return explicit
    if os.environ.get(TABLE_ENV):
        return Path(os.environ[TABLE_ENV])
    return DEFAULT_TABLE if DEFAULT_TABLE.is_file() else None


@dataclass
class OriginCount:
    key: str  # "AS64500 EXAMPLE-HOSTING", a country code, or "unknown"
    country: str
    sessions: int = 0
    sources: int = 0
    login_attempts: int = 0
    logged_in: int = 0


def count_by(sessions: Iterable[Session], table: OriginTable, by: str = "asn") -> list[OriginCount]:
    """Sessions, distinct sources and logins per network (by="asn") or per country
    (by="country"), busiest first. Addresses are looked up and counted, never kept."""
    if by not in ("asn", "country"):
        raise ValueError("by must be 'asn' or 'country'")
    counts: dict[str, OriginCount] = {}
    sources: dict[str, set[str]] = {}
    for s in sessions:
        origin = table.lookup(s.src_ip)
        if origin is None:
            key, country = "unknown", "??"
        else:
            key = origin.label if by == "asn" else origin.country
            country = origin.country
        entry = counts.setdefault(key, OriginCount(key, country))
        entry.sessions += 1
        entry.login_attempts += len(s.logins)
        entry.logged_in += s.logged_in
        sources.setdefault(key, set()).add(s.src_ip)
    for key, entry in counts.items():
        entry.sources = len(sources[key])
    return sorted(counts.values(), key=lambda c: (-c.sessions, c.key))
