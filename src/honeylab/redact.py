"""Redaction for anything shown from attacker text.

URLs and addresses in commands are defanged, the usual way to share indicators: still
readable, but no longer clickable or pasteable as a live link (`hxxp://198.51.100[.]20/x`).
Raw logs keep the original text; only what's printed or published is changed.
"""

from __future__ import annotations

import re

from honeylab.patterns import IPV4, IPV6_CANDIDATE, URL, is_ipv6

_SCHEMES = {"http": "hxxp", "https": "hxxps", "ftp": "fxp", "tftp": "txftp"}
_SCHEME = re.compile(r"^(https?|ftp|tftp)://", re.IGNORECASE)


def _defang_host_dot(text: str) -> str:
    """The last dot becomes [.]: enough to break the link, still easy to read."""
    head, dot, tail = text.rpartition(".")
    return f"{head}[.]{tail}" if dot else text


def defang_host(host: str) -> str:
    """A host on its own (a URL's hostname), defanged the way it would be inside the URL."""
    return host.replace(":", "[:]") if ":" in host else _defang_host_dot(host)


def _defang_url(match: re.Match[str]) -> str:
    url = match.group()
    scheme = _SCHEME.match(url)
    rest = url[scheme.end() :]
    host, slash, path = rest.partition("/")
    host = host.replace(":", "[:]") if host.startswith("[") else _defang_host_dot(host)
    return f"{_SCHEMES[scheme.group(1).lower()]}://{host}{slash}{path}"


def _defang_ipv4(match: re.Match[str]) -> str:
    address, colon, port = match.group().partition(":")
    return _defang_host_dot(address) + colon + port


def _defang_ipv6(match: re.Match[str]) -> str:
    text = match.group()
    return text.replace(":", "[:]") if is_ipv6(text) else text


def defang(text: str) -> str:
    """URLs and bare IPv4/IPv6 addresses in the text, defanged."""
    parts = []
    last = 0
    for match in URL.finditer(text):  # URLs whole first, so their hosts aren't done twice
        parts.append(_bare(text[last : match.start()]))
        parts.append(_defang_url(match))
        last = match.end()
    parts.append(_bare(text[last:]))
    return "".join(parts)


def _bare(text: str) -> str:
    return IPV6_CANDIDATE.sub(_defang_ipv6, IPV4.sub(_defang_ipv4, text))


def find_addresses(text: str) -> list[str]:
    """Every live IPv4 or IPv6 address in the text: the guard that published output must
    pass. Defanged forms (198.51.100[.]20) aren't live and aren't reported."""
    found = []
    for match in IPV4.finditer(text):
        address = match.group().partition(":")[0]
        if all(int(octet) <= 255 for octet in address.split(".")):
            found.append(address)
    found += [m.group() for m in IPV6_CANDIDATE.finditer(text) if is_ipv6(m.group())]
    return found
