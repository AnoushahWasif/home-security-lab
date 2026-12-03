"""Read shipped Cowrie logs from disk: plain or gzipped, capped, de-duplicated.

The shipper uploads each closed daily log once (`daily/`) and re-sends today's growing log
every hour (`live/`), so the same event can arrive several times. Events are dropped when
an identical one was already read. Files are read line by line with caps on line length
and decompressed size, so a hostile or corrupt file (a gzip bomb, one endless line) costs
bounded memory and can't stop the rest from being read.
"""

from __future__ import annotations

import gzip
import zlib
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

from honeylab.events import MAX_LINE_BYTES, Event, ParseStats, parse_lines

MAX_FILE_BYTES = 512 * 1024 * 1024  # decompressed; a busy day is tens of MB


@dataclass
class ReadStats:
    files: int = 0
    duplicates: int = 0
    parse: ParseStats = field(default_factory=ParseStats)
    # File names (never contents) that were cut short, and why.
    problems: list[tuple[str, str]] = field(default_factory=list)


def log_files(paths: Iterable[Path]) -> list[Path]:
    """The Cowrie logs among `paths`, directories searched recursively, in name order.

    Matches what Cowrie and the shipper write: cowrie.json, cowrie.json.2026-11-30 and
    either of those gzipped.
    """
    found: set[Path] = set()
    for path in paths:
        candidates = path.rglob("cowrie.json*") if path.is_dir() else [path]
        found.update(p for p in candidates if p.is_file() and not p.name.endswith(".shipped"))
    return sorted(found)


class _TooBig(Exception):
    pass


def _lines(stream: BinaryIO, budget: list[int]) -> Iterator[bytes]:
    """Lines of at most MAX_LINE_BYTES + 1 bytes. A longer line yields its first part
    (which the parser rejects as too long) and the rest is skipped, never held whole."""
    while True:
        line = stream.readline(MAX_LINE_BYTES + 1)
        if not line:
            return
        budget[0] -= len(line)
        if budget[0] < 0:
            raise _TooBig
        if len(line) > MAX_LINE_BYTES and not line.endswith(b"\n"):
            while True:
                rest = stream.readline(MAX_LINE_BYTES + 1)
                budget[0] -= len(rest)
                if budget[0] < 0:
                    raise _TooBig
                if not rest or rest.endswith(b"\n"):
                    break
        yield line


def _open(path: Path) -> BinaryIO:
    with path.open("rb") as probe:
        gzipped = probe.read(2) == b"\x1f\x8b"
    return gzip.open(path, "rb") if gzipped else path.open("rb")  # type: ignore[return-value]


def _key(event: Event) -> tuple:
    return (
        event.sensor,
        event.session,
        event.eventid,
        event.timestamp,
        event.src_ip,
        tuple(sorted(event.data.items())),
    )


def read_events(paths: Iterable[Path], stats: ReadStats | None = None) -> list[Event]:
    """Every distinct event in the given files and directories."""
    stats = stats if stats is not None else ReadStats()
    seen: set[tuple] = set()
    events: list[Event] = []
    for path in log_files(paths):
        stats.files += 1
        budget = [MAX_FILE_BYTES]
        try:
            with _open(path) as stream:
                for event in parse_lines(_lines(stream, budget), stats.parse):
                    key = _key(event)
                    if key in seen:
                        stats.duplicates += 1
                        continue
                    seen.add(key)
                    events.append(event)
        except _TooBig:
            stats.problems.append((path.name, "over the size cap, rest skipped"))
        except (OSError, EOFError, zlib.error):
            # gzip.BadGzipFile is an OSError. What was read before the damage is kept.
            stats.problems.append((path.name, "unreadable or corrupt, rest skipped"))
    return events
