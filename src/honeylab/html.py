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
  --series-1: #257de0; --series-2: #f47230;
}
@media (prefers-color-scheme: dark) {
  :root:where(:not([data-theme="light"])) {
    color-scheme: dark;
    --surface: #191919; --surface-2: #222222; --border: #383838;
    --text: #efefef; --text-2: #9c9c9c; --grid: #2c2c2c;
    --series-1: #338ced; --series-2: #e76624;
  }
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --surface: #191919; --surface-2: #222222; --border: #383838;
  --text: #efefef; --text-2: #9c9c9c; --grid: #2c2c2c;
  --series-1: #338ced; --series-2: #e76624;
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
    ]
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        '<meta name="referrer" content="no-referrer">'
        f"<title>{escape(title)}</title><style>{_STYLE}</style></head>"
        f"<body><main>{''.join(sections)}</main></body></html>\n"
    )
