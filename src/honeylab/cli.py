"""honeylab: turn Cowrie honeypot logs into sessions and, later, incidents."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path
from typing import TextIO

from honeylab import __version__
from honeylab.attack import Tag, tag_session
from honeylab.events import safe_text
from honeylab.reader import ReadStats, log_files, read_events
from honeylab.sessions import Session, build_sessions


def _summary(stats: ReadStats, sessions: list[Session], tags: list[list[Tag]], out: TextIO) -> None:
    parse = stats.parse
    print(
        f"files {stats.files}, lines {parse.lines}, lines rejected {parse.rejected_total}, "
        f"events {parse.events - stats.duplicates} (repeats dropped {stats.duplicates})",
        file=out,
    )
    for reason, count in sorted(parse.rejected.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  rejected: {reason}: {count}", file=out)
    for name, problem in stats.problems:
        print(f"  file {safe_text(name, 80)}: {problem}", file=out)

    protocols = Counter(s.protocol or "unknown" for s in sessions)
    logins = [a for s in sessions for a in s.logins]
    downloads = [d for s in sessions for d in s.downloads]
    print(
        f"sessions {len(sessions)} ("
        + ", ".join(f"{p} {n}" for p, n in sorted(protocols.items()))
        + f"), partial {sum(s.partial for s in sessions)}, "
        f"logged in {sum(s.logged_in for s in sessions)}",
        file=out,
    )
    print(
        f"login attempts {len(logins)} (accepted {sum(a.success for a in logins)}), "
        f"commands {sum(len(s.commands) for s in sessions)}, "
        f"downloads {len(downloads)} (failed {sum(d.failed for d in downloads)}), "
        f"key offers {sum(len(s.key_offers) for s in sessions)}, "
        f"forward requests {sum(len(s.forwards) for s in sessions)}",
        file=out,
    )
    techniques = Counter((t.technique.id, t.technique.name) for found in tags for t in found)
    if techniques:
        print("techniques (sessions with each):", file=out)
        for (tid, name), n in sorted(techniques.items(), key=lambda kv: (-kv[1], kv[0])):
            print(f"  {tid:<10} {n:>6}  {name}", file=out)
    conflicts = sum(s.src_ip_conflicts for s in sessions)
    if conflicts:
        print(f"  warning: {conflicts} events disagreed with their session's source", file=out)


def _table(sessions: list[Session], tags: list[list[Tag]], limit: int, out: TextIO) -> None:
    # No source addresses here: this output gets pasted into issues and notes.
    print(
        f"{'start (UTC)':<19} {'session':<12} {'proto':<6} {'secs':>7} "
        f"{'logins':>7} {'cmds':>5} {'dl':>3}  {'client':<24} techniques",
        file=out,
    )
    start = 0 if limit <= 0 else max(0, len(sessions) - limit)
    shown = sessions[start:]
    for s, found in zip(shown, tags[start:], strict=True):
        ok = sum(a.success for a in s.logins)
        flag = "*" if s.partial else " "
        print(
            f"{s.start:%Y-%m-%d %H:%M:%S} {safe_text(s.id, 12):<12} "
            f"{safe_text(s.protocol or '?', 6):<6} {s.duration:>7.1f}{flag}"
            f"{f'{ok}/{len(s.logins)}':>7} {len(s.commands):>5} {len(s.downloads):>3}  "
            f"{safe_text(s.client_version or '', 24):<24} "
            f"{','.join(t.technique.id for t in found)}",
            file=out,
        )
    if len(shown) < len(sessions):
        print(
            f"({len(sessions) - len(shown)} older sessions not shown; --limit 0 for all)", file=out
        )
    if any(s.partial for s in shown):
        print("* partial: connect or close not in these logs", file=out)


def _sessions(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    # A typo in one of several paths would otherwise quietly drop part of the data.
    for path in args.paths:
        if not path.exists():
            print(f"honeylab: warning: {safe_text(str(path), 200)} does not exist", file=err)
    if not log_files(args.paths):
        print("honeylab: no Cowrie logs (cowrie.json*) found in the given paths", file=err)
        return 2
    stats = ReadStats()
    sessions = build_sessions(read_events(args.paths, stats))
    tags = [tag_session(s) for s in sessions]
    _summary(stats, sessions, tags, out)
    if args.list:
        print(file=out)
        _table(sessions, tags, args.limit, out)
    return 0


def main(
    argv: list[str] | None = None, out: TextIO | None = None, err: TextIO | None = None
) -> int:
    out, err = out or sys.stdout, err or sys.stderr
    parser = argparse.ArgumentParser(prog="honeylab", description=__doc__)
    parser.add_argument("--version", action="version", version=f"honeylab {__version__}")
    commands = parser.add_subparsers(dest="command")

    sessions = commands.add_parser(
        "sessions",
        help="read Cowrie logs and summarise the sessions in them",
        description="Read Cowrie JSON logs (plain or .gz, files or folders) and summarise "
        "the sessions. Attacker IPs are never printed.",
    )
    sessions.add_argument("paths", nargs="+", type=Path, help="log files or folders")
    sessions.add_argument("--list", action="store_true", help="also list sessions, newest last")
    sessions.add_argument(
        "--limit", type=int, default=50, help="sessions to list, most recent (0: all)"
    )

    args = parser.parse_args(argv)
    if args.command == "sessions":
        return _sessions(args, out, err)
    parser.print_help(out)
    return 0
