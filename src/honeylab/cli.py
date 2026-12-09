"""honeylab: turn Cowrie honeypot logs into sessions and, later, incidents."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import TextIO

from honeylab import __version__
from honeylab.attack import Tag, tag_sessions
from honeylab.campaigns import Campaign, find_campaigns
from honeylab.events import safe_text
from honeylab.html import render
from honeylab.incident import build_incidents, incident
from honeylab.indicators import file_stats, installed_keys
from honeylab.origins import TableError, count_by, load_table, table_path
from honeylab.pull import bucket_from_terraform, sync_command
from honeylab.reader import ReadStats, log_files, read_events
from honeylab.redact import defang, find_addresses
from honeylab.report import build_report, to_dict
from honeylab.sessions import Session, build_sessions
from honeylab.shapes import session_shape
from honeylab.summarise import summarise


def _attacker(text: str, limit: int) -> str:
    """Attacker text as printed: URLs and addresses defanged, then made safe to show."""
    return safe_text(defang(text), limit)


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
            f"{_attacker(s.client_version or '', 24):<24} "
            f"{','.join(t.technique.id for t in found)}",
            file=out,
        )
    if len(shown) < len(sessions):
        print(
            f"({len(sessions) - len(shown)} older sessions not shown; --limit 0 for all)", file=out
        )
    if any(s.partial for s in shown):
        print("* partial: connect or close not in these logs", file=out)


def _logs_found(paths: list[Path], err: TextIO) -> bool:
    # A typo in one of several paths would otherwise quietly drop part of the data.
    for path in paths:
        if not path.exists():
            print(f"honeylab: warning: {safe_text(str(path), 200)} does not exist", file=err)
    if not log_files(paths):
        print("honeylab: no Cowrie logs (cowrie.json*) found in the given paths", file=err)
        return False
    return True


def _sessions(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    if not _logs_found(args.paths, err):
        return 2
    stats = ReadStats()
    sessions = build_sessions(read_events(args.paths, stats))
    tags = tag_sessions(sessions)
    _summary(stats, sessions, tags, out)
    if args.list:
        print(file=out)
        _table(sessions, tags, args.limit, out)
    return 0


MAX_SHOWN = 50  # logins or commands printed per session; the rest are counted


def _tags_by_session(sessions: list[Session]) -> dict[int, list[Tag]]:
    """Tags read across all sessions (so per-source brute force counts), by session."""
    return {id(s): tags for s, tags in zip(sessions, tag_sessions(sessions), strict=True)}


def _show_one(s: Session, out: TextIO, tags: list[Tag], campaign: Campaign | None = None) -> None:
    print(f"session {safe_text(s.id)} on {safe_text(s.sensor) or '?'}", file=out)
    if campaign:
        others = len(campaign.sessions) - 1
        print(f"  campaign {campaign.id} (with {others} other sessions)", file=out)
    print(
        f"  {s.start:%Y-%m-%d %H:%M:%S} UTC, {s.duration:.1f}s, {safe_text(s.protocol or '?')}"
        + (", partial" if s.partial else ""),
        file=out,
    )
    print(f"  client {_attacker(s.client_version or '?', 80)}, hassh {s.hassh or '?'}", file=out)
    print(f"  summary: {summarise(incident(s, tags, campaign)).text}", file=out)
    sections = [
        (
            "logins",
            [
                f"{a.username} / {a.password} ({'accepted' if a.success else 'failed'})"
                for a in s.logins
            ],
        ),
        ("commands", [c.input for c in s.commands]),
        (
            "downloads",
            [f"{d.url or '?'} ({'failed' if d.failed else d.shasum})" for d in s.downloads],
        ),
    ]
    for title, items in sections:
        if not items:
            continue
        print(f"  {title}:", file=out)
        for item in items[:MAX_SHOWN]:
            print(f"    {_attacker(item, 300)}", file=out)
        if len(items) > MAX_SHOWN:
            print(f"    ({len(items) - MAX_SHOWN} more)", file=out)
    keys = installed_keys(s)
    if keys:
        print("  installed keys:", file=out)
        for key in keys:
            print(
                f"    {key.fingerprint} {key.key_type} {_attacker(key.comment, 64)}".rstrip(),
                file=out,
            )
    print("  techniques:" if tags else "  techniques: none", file=out)
    for tag in tags:
        print(f"    {tag.technique.id} {tag.technique.name}  {tag.technique.url}", file=out)
        for ev in tag.evidence:
            print(f"      {ev.timestamp:%H:%M:%S} {ev.kind}: {_attacker(ev.detail, 200)}", file=out)
        if tag.total > len(tag.evidence):
            print(f"      ({tag.total - len(tag.evidence)} more)", file=out)


def _show(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    if not _logs_found(args.paths, err):
        return 2
    wanted = args.session.lower()
    sessions = build_sessions(read_events(args.paths))
    found = [s for s in sessions if s.id.startswith(wanted)]
    if not found:
        print(f"honeylab: no session starting with {safe_text(wanted, 40)}", file=err)
        return 1
    campaign_of = {id(s): c for c in find_campaigns(sessions) for s in c.sessions}
    tags_of = _tags_by_session(sessions)
    for i, s in enumerate(found):
        if i:
            print(file=out)
        _show_one(s, out, tags_of[id(s)], campaign_of.get(id(s)))
    return 0


def _summaries(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    if not _logs_found(args.paths, err):
        return 2
    incidents = build_incidents(build_sessions(read_events(args.paths)))
    if not incidents:
        print("no sessions in these logs", file=out)
        return 0
    start = 0 if args.limit <= 0 else max(0, len(incidents) - args.limit)
    for found in incidents[start:]:
        print(f"{found.id}  {summarise(found).text}", file=out)
    if start:
        print(f"({start} older sessions not shown; --limit 0 for all)", file=out)
    return 0


def _downloads(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    if not _logs_found(args.paths, err):
        return 2
    stats = file_stats(build_sessions(read_events(args.paths)))
    if not stats:
        print("no files were downloaded in these logs", file=out)
        return 0
    print(
        f"{'sha256':<64} {'sessions':>8} {'sources':>7} {'urls':>4} {'hosts':>5}  "
        "first seen (UTC)     last seen (UTC)",
        file=out,
    )
    shown = stats if args.limit <= 0 else stats[: args.limit]
    for f in shown:
        print(
            f"{f.shasum} {f.sessions:>8} {f.sources:>7} {f.urls:>4} {f.hosts:>5}  "
            f"{f.first_seen:%Y-%m-%d %H:%M:%S}  {f.last_seen:%Y-%m-%d %H:%M:%S}",
            file=out,
        )
    if len(shown) < len(stats):
        print(f"({len(stats) - len(shown)} more; --limit 0 for all)", file=out)
    return 0


def _link_text(kind: str, value: str) -> str:
    return f"{kind} {value[:19] if kind == 'key' else value[:16]}"


def _campaign_detail(c: Campaign, tags_of: dict[int, list[Tag]], out: TextIO) -> None:
    print(
        f"campaign {c.id}: {len(c.sessions)} sessions from {c.sources} sources, "
        f"{c.first_seen:%Y-%m-%d %H:%M} to {c.last_seen:%Y-%m-%d %H:%M} UTC",
        file=out,
    )
    print(f"  id from: {_link_text(*c.anchor)}", file=out)
    print("  linked by:", file=out)
    for kind, value in sorted(c.links):
        print(f"    {_link_text(kind, value)}", file=out)
    clients = Counter((s.client_version or "?", s.hassh or "?") for s in c.sessions)
    print("  clients (labels only, never used to link):", file=out)
    for (version, hassh), n in clients.most_common(5):
        print(f"    {n:>5}  {_attacker(version, 40)}  hassh {hassh}", file=out)
    shape = next((session_shape(s) for s in c.sessions if not session_shape(s).trivial), None)
    if shape:
        print("  script (first session's shape):", file=out)
        for line in shape.lines[:MAX_SHOWN]:
            print(f"    {_attacker(line, 300)}", file=out)
    print("  sessions:", file=out)
    for s in c.sessions[:MAX_SHOWN]:
        techniques = ",".join(t.technique.id for t in tags_of[id(s)])
        print(f"    {s.start:%Y-%m-%d %H:%M:%S} {safe_text(s.id)}  {techniques}", file=out)
    if len(c.sessions) > MAX_SHOWN:
        print(f"    ({len(c.sessions) - MAX_SHOWN} more)", file=out)


def _campaigns(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    if not _logs_found(args.paths, err):
        return 2
    sessions = build_sessions(read_events(args.paths))
    found = find_campaigns(sessions)
    tags_of = _tags_by_session(sessions)
    if args.id:
        wanted = [c for c in found if c.id.lower() == args.id.lower()]
        if not wanted:
            print(f"honeylab: no campaign {safe_text(args.id, 20)}", file=err)
            return 1
        _campaign_detail(wanted[0], tags_of, out)
        return 0
    if not found:
        print("no campaigns: no two sessions share a key, a file or a command shape", file=out)
        return 0
    print(
        f"{'campaign':<10} {'sessions':>8} {'sources':>7}  {'first seen (UTC)':<16}  "
        f"{'last seen (UTC)':<16}  {'linked by':<24} techniques",
        file=out,
    )
    shown = found if args.limit <= 0 else found[: args.limit]
    for c in shown:
        kinds = sorted({kind for kind, _ in c.links}, key=["key", "file", "shape"].index)
        techniques = sorted({t.technique.id for s in c.sessions for t in tags_of[id(s)]})
        print(
            f"{c.id:<10} {len(c.sessions):>8} {c.sources:>7}  {c.first_seen:%Y-%m-%d %H:%M}  "
            f"{c.last_seen:%Y-%m-%d %H:%M}  {'+'.join(kinds):<24} {','.join(techniques)}",
            file=out,
        )
    if len(shown) < len(found):
        print(f"({len(found) - len(shown)} more; --limit 0 for all)", file=out)
    return 0


def _sources(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    if not _logs_found(args.paths, err):
        return 2
    path = table_path(args.table)
    if path is None:
        print(
            "honeylab: no network table. Download ip2asn-combined.tsv.gz from "
            "iptoasn.com into data/, or pass --table (see README)",
            file=err,
        )
        return 2
    try:
        table = load_table(path)
    except TableError as exc:
        print(f"honeylab: {exc}", file=err)
        return 2
    counts = count_by(build_sessions(read_events(args.paths)), table, by=args.by)
    label = "network" if args.by == "asn" else "country"
    print(
        f"{label:<40} {'sessions':>8} {'sources':>7} {'logins':>7} {'logged in':>9}",
        file=out,
    )
    shown = counts if args.limit <= 0 else counts[: args.limit]
    for c in shown:
        print(
            f"{safe_text(c.key, 40):<40} {c.sessions:>8} {c.sources:>7} "
            f"{c.login_attempts:>7} {c.logged_in:>9}",
            file=out,
        )
    if len(shown) < len(counts):
        print(f"({len(counts) - len(shown)} more; --limit 0 for all)", file=out)
    return 0


def _positive(text: str) -> int:
    """argparse type: a whole number of at least 1 (a slice by 0 or -3 would be wrong)."""
    try:
        value = int(text)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a whole number") from None
    if value < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return value


def _write_atomically(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def _report(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    if not _logs_found(args.paths, err):
        return 2
    table = None
    path = table_path(args.table)
    if path is not None:
        try:
            table = load_table(path)
        except TableError as exc:
            print(f"honeylab: {exc}", file=err)
            return 2
    report = build_report(build_sessions(read_events(args.paths)), top=args.top, table=table)
    page = render(report, title=args.title)
    data = json.dumps(to_dict(report), indent=2)
    # The privacy promise, enforced: nothing is written if a live address got through.
    for name, text in (("index.html", page), ("report.json", data)):
        leaks = find_addresses(text)
        if leaks:
            print(
                f"honeylab: refusing to write the report: {len(leaks)} address(es) in {name}. "
                "This is a bug; please report it (without the addresses).",
                file=err,
            )
            return 3
    args.out.mkdir(parents=True, exist_ok=True)
    _write_atomically(args.out / "index.html", page)
    _write_atomically(args.out / "report.json", data)
    origins = "with networks and countries" if table else "without networks (no table)"
    print(
        f"wrote {args.out / 'index.html'} and report.json: {report.totals.sessions} sessions, "
        f"{origins}",
        file=out,
    )
    return 0


def _pull(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    bucket = args.bucket or bucket_from_terraform()
    if bucket is None:
        print(
            "honeylab: no bucket given and none from `terraform output` (is the stack "
            "applied, and Terraform installed?). Pass --bucket.",
            file=err,
        )
        return 2
    try:
        command = sync_command(bucket, args.dest, args.profile)
    except ValueError as exc:
        print(f"honeylab: {exc}", file=err)
        return 2
    args.dest.mkdir(parents=True, exist_ok=True)
    try:
        result = subprocess.run(command, check=False)
    except OSError:
        print("honeylab: the AWS CLI (aws) isn't installed or isn't on PATH", file=err)
        return 2
    if result.returncode != 0:
        print(f"honeylab: aws s3 sync failed (exit {result.returncode})", file=err)
        return 1
    files = len(log_files([args.dest / "cowrie"])) if (args.dest / "cowrie").exists() else 0
    print(f"{args.dest / 'cowrie'} now holds {files} log files", file=out)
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

    show = commands.add_parser(
        "show",
        help="one session in full, with each technique and its evidence",
        description="Show one session: logins, commands, downloads, and every ATT&CK "
        "technique with the evidence behind it, so each tag can be checked by hand.",
    )
    show.add_argument("session", help="session id, or the start of one")
    show.add_argument("paths", nargs="+", type=Path, help="log files or folders")

    summaries = commands.add_parser(
        "summaries",
        help="one plain-language summary per session",
        description="Summarise each session in a sentence or two, newest last. No source "
        "addresses; typed addresses and URLs are defanged.",
    )
    summaries.add_argument("paths", nargs="+", type=Path, help="log files or folders")
    summaries.add_argument("--limit", type=int, default=50, help="sessions to list (0: all)")

    downloads = commands.add_parser(
        "downloads",
        help="every downloaded file by hash, with how widely it was seen",
        description="List each downloaded file's SHA-256 with the number of sessions and "
        "sources that fetched it, and how many URLs and hosts served it. Hashes can be "
        "looked up on public malware services; the files themselves are never kept.",
    )
    downloads.add_argument("paths", nargs="+", type=Path, help="log files or folders")
    downloads.add_argument("--limit", type=int, default=50, help="files to list (0: all)")

    campaigns = commands.add_parser(
        "campaigns",
        help="sessions grouped into campaigns by shared keys, files and command shapes",
        description="Group sessions from many sources into campaigns: sessions that share "
        "an installed SSH key, a downloaded file, or a non-trivial command shape. Sources "
        "are counted, never listed.",
    )
    campaigns.add_argument("paths", nargs="+", type=Path, help="log files or folders")
    campaigns.add_argument("--limit", type=int, default=50, help="campaigns to list (0: all)")
    campaigns.add_argument("--id", help="show one campaign in detail")

    sources = commands.add_parser(
        "sources",
        help="where attacks come from: sessions by network or by country",
        description="Count sessions, distinct sources and logins per network (AS) or per "
        "country, from an offline table (iptoasn.com). Addresses are looked up locally "
        "and counted, never printed.",
    )
    sources.add_argument("paths", nargs="+", type=Path, help="log files or folders")
    sources.add_argument("--by", choices=("asn", "country"), default="asn")
    sources.add_argument(
        "--table", type=Path, help="ip2asn table (default: data/ or $HONEYLAB_ASN_TABLE)"
    )
    sources.add_argument("--limit", type=int, default=30, help="rows to list (0: all)")

    report = commands.add_parser(
        "report",
        help="write the publishable report: one HTML page and its data as JSON",
        description="Write report/index.html (self-contained, no scripts) and report.json "
        "with aggregate counts only. Refuses to write anything if a live IP address would "
        "be in either file.",
    )
    report.add_argument("paths", nargs="+", type=Path, help="log files or folders")
    report.add_argument("-o", "--out", type=Path, default=Path("report"), help="output folder")
    report.add_argument("--table", type=Path, help="ip2asn table for networks and countries")
    report.add_argument("--title", default="SSH honeypot report")
    report.add_argument("--top", type=_positive, default=20, help="rows per ranked list")

    pull = commands.add_parser(
        "pull",
        help="fetch the shipped logs from the bucket (aws s3 sync, never deletes)",
        description="Copy new Cowrie logs from the log bucket's cowrie/ prefix into a local "
        "folder with the AWS CLI and your own credentials. Nothing local is deleted.",
    )
    pull.add_argument("--bucket", help="log bucket (default: terraform output log_bucket)")
    pull.add_argument(
        "--dest", type=Path, default=Path("data"), help="local folder (default: data/)"
    )
    pull.add_argument("--profile", help="AWS CLI profile to use")

    args = parser.parse_args(argv)
    if args.command == "sessions":
        return _sessions(args, out, err)
    if args.command == "show":
        return _show(args, out, err)
    if args.command == "summaries":
        return _summaries(args, out, err)
    if args.command == "downloads":
        return _downloads(args, out, err)
    if args.command == "campaigns":
        return _campaigns(args, out, err)
    if args.command == "sources":
        return _sources(args, out, err)
    if args.command == "report":
        return _report(args, out, err)
    if args.command == "pull":
        return _pull(args, out, err)
    parser.print_help(out)
    return 0
