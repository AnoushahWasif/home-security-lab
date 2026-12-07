"""The report as one self-contained HTML page.

No scripts, no external stylesheets, fonts or images: the file can be opened anywhere or
published as is, and requests nothing. Every string from an attacker is defanged (in
honeylab.report), made safe with safe_text, then HTML-escaped, in that order, here in
`_attacker`. Numbers and fixed labels are the only other content.
"""

from __future__ import annotations

from html import escape

from honeylab.events import safe_text
from honeylab.report import Report

# Colour roles, from the data-viz reference palette (categorical slots 1-2 are a
# validated adjacent pair in both modes). Dark values are selected steps, not a flip.
_STYLE = """
:root {
  color-scheme: light;
  --surface: #ffffff; --surface-2: #f5f5f5; --border: #e0e0e0;
  --text: #191919; --text-2: #666666; --grid: #ececec;
  --series-1: #257de0; --series-2: #f47230; --series-3: #00b894;
}
@media (prefers-color-scheme: dark) {
  :root:where(:not([data-theme="light"])) {
    color-scheme: dark;
    --surface: #191919; --surface-2: #222222; --border: #383838;
    --text: #efefef; --text-2: #9c9c9c; --grid: #2c2c2c;
    --series-1: #338ced; --series-2: #e76624; --series-3: #00a888;
  }
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --surface: #191919; --surface-2: #222222; --border: #383838;
  --text: #efefef; --text-2: #9c9c9c; --grid: #2c2c2c;
  --series-1: #338ced; --series-2: #e76624; --series-3: #00a888;
}
* { box-sizing: border-box; }
body {
  margin: 0; background: var(--surface); color: var(--text);
  font: 15px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
}
main { max-width: 960px; margin: 0 auto; padding: 32px 16px 64px; }
h1 { font-size: 26px; margin: 0 0 4px; }
h2 { font-size: 19px; margin: 40px 0 8px; }
p.lede, .note { color: var(--text-2); margin: 0 0 16px; }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 12px; }
.tile { background: var(--surface-2); border-radius: 8px; padding: 12px 14px; }
.tile .value { font-size: 24px; font-weight: 600; font-variant-numeric: tabular-nums; }
.tile .label { color: var(--text-2); font-size: 13px; }
table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
th, td { text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--border); }
th { color: var(--text-2); font-weight: 500; font-size: 13px; }
td.num, th.num { text-align: right; }
code { font-size: 13px; overflow-wrap: anywhere; }
.scroll { overflow-x: auto; }
details { margin-top: 8px; }
summary { color: var(--text-2); cursor: pointer; font-size: 13px; }
a { color: var(--series-1); }
svg text { fill: var(--text-2); font-size: 12px; }
svg .label { fill: var(--text); }
.bars { display: grid; gap: 6px; }
.bar-row { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 3fr) 92px; gap: 10px; align-items: center; }
.bar-label { font-size: 14px; }
.bar-track { height: 12px; }
.bar { height: 100%; background: var(--series-1); border-radius: 0 4px 4px 0; }
.bar-value { text-align: right; font-variant-numeric: tabular-nums; }
@media (max-width: 560px) { .bar-row { grid-template-columns: 1fr 72px; } .bar-track { grid-column: 1 / -1; order: 3; } }
"""


def _attacker(text: str, limit: int = 120) -> str:
    """Attacker text for HTML. It arrives defanged; safe_text shows control characters
    as escapes and caps the length; escape() keeps it from being markup."""
    return escape(safe_text(text, limit))


def _tile(value: str, label: str) -> str:
    return (
        f'<div class="tile"><div class="value">{value}</div><div class="label">{label}</div></div>'
    )


def _when(report: Report) -> str:
    t = report.totals
    if t.first_seen is None:
        return "No sessions yet."
    return (
        f"{t.first_seen:%Y-%m-%d %H:%M} to {t.last_seen:%Y-%m-%d %H:%M} UTC, "
        f"{len(report.days)} day{'s' if len(report.days) != 1 else ''}"
    )


def render(report: Report, title: str = "SSH honeypot report") -> str:
    t = report.totals
    tiles = "".join(
        [
            _tile(f"{t.sessions:,}", "sessions"),
            _tile(f"{t.sources:,}", "source addresses"),
            _tile(f"{t.login_attempts:,}", "login attempts"),
            _tile(f"{t.logged_in:,}", "sessions that logged in"),
            _tile(f"{t.commands:,}", "commands run"),
            _tile(f"{t.downloads:,}", "files fetched"),
        ]
    )
    sections = [
        f"<h1>{escape(title)}</h1>",
        f'<p class="lede">{_when(report)}</p>',
        f'<div class="tiles">{tiles}</div>',
        _day_chart(report),
        _technique_bars(report),
        _credentials(report),
        _campaigns(report),
        _files(report),
        _origins(report),
    ]
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body><main>{''.join(sections)}</main></body></html>\n"
    )


# --- sessions per day --------------------------------------------------------------------

_W, _H = 900, 260
_LEFT, _RIGHT, _TOP, _BOTTOM = 48, 64, 12, 28


def _nice_max(value: int) -> int:
    """A round axis maximum at or above value: 1, 2, 5 times a power of ten."""
    if value <= 0:
        return 1
    step = 1
    while True:
        for m in (1, 2, 5):
            if m * step >= value:
                return m * step
        step *= 10


def _ticks(top: int) -> int:
    """How many equal steps divide the axis into whole numbers: 5 for 50, 4 for 20, 2 for 2."""
    return next(n for n in (5, 4, 2, 1) if top % n == 0)


def _bar_path(x: float, y: float, w: float, h: float, round_top: bool) -> str:
    """A bar from the baseline up; only its data end (the top) is rounded, 4px max."""
    r = min(4.0, w / 2, h) if round_top else 0.0
    return (
        f"M{x:.1f},{y + h:.1f} V{y + r:.1f} Q{x:.1f},{y:.1f} {x + r:.1f},{y:.1f} "
        f"H{x + w - r:.1f} Q{x + w:.1f},{y:.1f} {x + w:.1f},{y + r:.1f} V{y + h:.1f} Z"
    )


def _day_chart(report: Report) -> str:
    days = report.days
    if not days:
        return ""
    other = [d.sessions - d.ssh - d.telnet for d in days]
    series = [
        ("SSH", "--series-1", [d.ssh for d in days]),
        ("Telnet", "--series-2", [d.telnet for d in days]),
    ]
    if any(other):
        series.append(("Unknown protocol", "--series-3", other))
    top = _nice_max(max(d.sessions for d in days))
    plot_w, plot_h = _W - _LEFT - _RIGHT, _H - _TOP - _BOTTOM
    band = plot_w / len(days)
    bar_w = max(2.0, min(28.0, band * 0.6))
    scale = plot_h / top
    parts = []
    ticks = _ticks(top)
    for i in range(ticks + 1):  # recessive grid and y labels, whole numbers only
        value = top * i / ticks
        y = _TOP + plot_h - value * scale
        parts.append(
            f'<line x1="{_LEFT}" x2="{_W - _RIGHT}" y1="{y:.1f}" y2="{y:.1f}" stroke="var(--grid)"/>'
        )
        parts.append(f'<text x="{_LEFT - 8}" y="{y + 4:.1f}" text-anchor="end">{value:g}</text>')
    every = max(1, -(-len(days) // 10))  # at most ~10 date labels, so they never collide
    for i, day in enumerate(days):
        x = _LEFT + band * i + (band - bar_w) / 2
        base = _TOP + plot_h
        stacked = [(name, var, values[i]) for name, var, values in series if values[i]]
        for j, (_name, var, value) in enumerate(stacked):
            h = value * scale
            gap = 2.0 if j < len(stacked) - 1 and h > 3 else 0.0  # 2px surface gap between segments
            parts.append(
                f'<path d="{_bar_path(x, base - h, bar_w, h - gap, j == len(stacked) - 1)}" fill="var({var})"/>'
            )
            base -= h
        if i % every == 0 or i == len(days) - 1:
            parts.append(
                f'<text x="{x + bar_w / 2:.1f}" y="{_H - 8}" text-anchor="middle">{day.day:%m-%d}</text>'
            )
        detail = ", ".join(f"{name} {values[i]}" for name, _, values in series)
        parts.append(  # hit target: the whole column, bigger than the bar
            f'<rect x="{_LEFT + band * i:.1f}" y="{_TOP}" width="{band:.1f}" height="{plot_h}" fill="transparent">'
            f"<title>{day.day:%Y-%m-%d}: {day.sessions} sessions ({detail})</title></rect>"
        )
    # Direct labels beside the last column's segments, where they're tall enough to read.
    last, base = len(days) - 1, _TOP + plot_h
    x_label = _LEFT + band * last + (band + bar_w) / 2 + 6
    for name, _, values in series:
        h = values[last] * scale
        if h >= 14:
            parts.append(
                f'<text class="label" x="{x_label:.1f}" y="{base - h / 2 + 4:.1f}">{name}</text>'
            )
        base -= h
    legend = " ".join(
        f'<span style="display:inline-flex;align-items:center;gap:6px;margin-right:14px">'
        f'<span style="width:10px;height:10px;border-radius:2px;background:var({var})"></span>{name}</span>'
        for name, var, _ in series
    )
    rows = "".join(
        f"<tr><td>{d.day:%Y-%m-%d}</td><td class=num>{d.sessions}</td><td class=num>{d.ssh}</td>"
        f"<td class=num>{d.telnet}</td><td class=num>{d.login_attempts}</td><td class=num>{d.logged_in}</td></tr>"
        for d in days
    )
    return (
        "<h2>Sessions per day</h2>"
        '<p class="note">Each connection to the honeypot, by UTC day. Days with none are shown as gaps.</p>'
        f'<div class="note">{legend}</div>'
        f'<svg viewBox="0 0 {_W} {_H}" width="100%" role="img" '
        f'aria-label="Sessions per day, {len(days)} days">{"".join(parts)}</svg>'
        "<details><summary>Table</summary><div class=scroll><table>"
        "<tr><th>Day</th><th class=num>Sessions</th><th class=num>SSH</th><th class=num>Telnet</th>"
        "<th class=num>Login attempts</th><th class=num>Logged in</th></tr>"
        f"{rows}</table></div></details>"
    )


# --- techniques --------------------------------------------------------------------------


def _technique_bars(report: Report) -> str:
    rows = report.techniques
    if not rows:
        return "<h2>ATT&amp;CK techniques</h2><p class=note>No technique was seen.</p>"
    top = max(r.sessions for r in rows)
    items = "".join(
        f'<div class="bar-row" role="listitem" title="{escape(r.id)} {escape(r.name)}: {r.sessions} sessions ({r.share:.0%})">'
        f'<div class="bar-label"><a href="{escape(r.url)}">{escape(r.id)}</a> {escape(r.name)}</div>'
        f'<div class="bar-track"><div class="bar" style="width:{max(r.sessions / top * 100, 0.5):.1f}%"></div></div>'
        f'<div class="bar-value">{r.sessions:,} <span class="note">({r.share:.0%})</span></div></div>'
        for r in rows
    )
    return (
        "<h2>ATT&amp;CK techniques</h2>"
        '<p class="note">Sessions that showed each technique, by rule. Every tag has evidence; '
        "<code>honeylab show</code> prints it for any session.</p>"
        f'<div class="bars" role="list">{items}</div>'
    )


# --- tables ------------------------------------------------------------------------------


def _ranked_table(title: str, rows) -> str:
    body = "".join(
        f"<tr><td><code>{_attacker(r.label, 60)}</code></td><td class=num>{r.count:,}</td></tr>"
        for r in rows
    )
    return f"<div><table><tr><th>{title}</th><th class=num>Tries</th></tr>{body}</table></div>"


def _credentials(report: Report) -> str:
    if not report.pairs:
        return ""
    return (
        "<h2>What they tried</h2>"
        '<p class="note">Most tried usernames, passwords and pairs, by login attempts. '
        "Shown as typed, with control characters escaped.</p>"
        '<div class="tiles" style="align-items:start">'
        f"{_ranked_table('Username', report.usernames)}"
        f"{_ranked_table('Password', report.passwords)}"
        f"{_ranked_table('Username / password', report.pairs)}"
        "</div>"
    )


def _campaigns(report: Report) -> str:
    if not report.campaigns:
        return (
            "<h2>Campaigns</h2><p class=note>No two sessions shared an installed key, "
            "a downloaded file or a command shape.</p>"
        )
    rows = "".join(
        f"<tr><td><code>{escape(c.id)}</code></td><td class=num>{c.sessions:,}</td>"
        f"<td class=num>{c.sources:,}</td><td>{c.first_seen:%Y-%m-%d}</td><td>{c.last_seen:%Y-%m-%d}</td>"
        f"<td>{escape(' + '.join(c.linked_by))}</td><td>{escape(', '.join(c.techniques))}</td></tr>"
        for c in report.campaigns
    )
    return (
        "<h2>Campaigns</h2>"
        '<p class="note">Sessions from many sources linked by a shared installed SSH key, '
        "downloaded file or command shape. Sources are counted, never listed.</p>"
        "<div class=scroll><table><tr><th>Campaign</th><th class=num>Sessions</th>"
        "<th class=num>Sources</th><th>First</th><th>Last</th><th>Linked by</th>"
        f"<th>Techniques</th></tr>{rows}</table></div>"
    )


def _files(report: Report) -> str:
    if not report.files:
        return ""
    rows = "".join(
        f"<tr><td><code>{escape(f.sha256)}</code></td><td class=num>{f.sessions:,}</td>"
        f"<td class=num>{f.sources:,}</td><td class=num>{f.hosts:,}</td></tr>"
        for f in report.files
    )
    return (
        "<h2>Files fetched</h2>"
        '<p class="note">SHA-256 of each file attackers downloaded. The files themselves were '
        "deleted on the honeypot within the hour; the hashes can be looked up on public malware "
        "services.</p>"
        "<div class=scroll><table><tr><th>SHA-256</th><th class=num>Sessions</th>"
        f"<th class=num>Sources</th><th class=num>Hosts</th></tr>{rows}</table></div>"
    )


def _origin_table(title: str, rows) -> str:
    body = "".join(
        f"<tr><td>{_attacker(r.key, 60)}</td><td class=num>{r.sessions:,}</td>"
        f"<td class=num>{r.sources:,}</td><td class=num>{r.login_attempts:,}</td></tr>"
        for r in rows
    )
    return (
        f"<div class=scroll><table><tr><th>{title}</th><th class=num>Sessions</th>"
        f"<th class=num>Sources</th><th class=num>Logins</th></tr>{body}</table></div>"
    )


def _origins(report: Report) -> str:
    if report.networks is None or report.countries is None:
        return ""
    return (
        "<h2>Where it came from</h2>"
        '<p class="note">Networks and countries of the source addresses, looked up offline '
        "(iptoasn.com). Many are hacked machines whose owners did nothing wrong, so addresses "
        "are never shown.</p>"
        '<div class="tiles" style="align-items:start">'
        f"{_origin_table('Network', report.networks)}{_origin_table('Country', report.countries)}"
        "</div>"
    )
