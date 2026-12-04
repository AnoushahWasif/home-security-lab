import ipaddress

import pytest

from honeylab.origins import Origin, parse_range


def test_parse_ipv4_range():
    start, end, origin = parse_range("1.0.0.0\t1.0.0.255\t13335\tUS\tCLOUDFLARENET\n")
    assert (start, end) == (ipaddress.ip_address("1.0.0.0"), ipaddress.ip_address("1.0.0.255"))
    assert origin == Origin(13335, "US", "CLOUDFLARENET")
    assert origin.label == "AS13335 CLOUDFLARENET"


def test_parse_ipv6_range():
    start, end, origin = parse_range("2001:db8::\t2001:db8::ffff\t64500\tDE\tEXAMPLE-AS")
    assert start.version == 6 and origin.asn == 64500


def test_unrouted_space_has_no_origin():
    assert parse_range("0.0.0.0\t0.255.255.255\t0\tNone\tNot routed")[2] is None


def test_missing_country_becomes_unknown():
    assert parse_range("10.0.0.0\t10.0.0.255\t64501\tNone\tX")[2].country == "??"


@pytest.mark.parametrize(
    "line",
    [
        "",
        "garbage",
        "1.0.0.0\t1.0.0.255\t13335\tUS",  # too few fields
        "1.0.0.0\t1.0.0.255\tAS13335\tUS\tX",
        "1.0.0.255\t1.0.0.0\t13335\tUS\tX",  # start after end
        "1.0.0.0\t2001:db8::\t13335\tUS\tX",  # mixed versions
        "1.0.0.0\t1.0.0.x\t13335\tUS\tX",
        "1.0.0.0\t1.0.0.255\t99999999999\tUS\tX",
    ],
)
def test_malformed_lines_are_skipped(line):
    assert parse_range(line) is None


def test_long_names_are_cut():
    assert len(parse_range("1.0.0.0\t1.0.0.1\t1\tUS\t" + "x" * 1000)[2].name) == 128


TABLE_LINES = [
    "0.0.0.0\t0.255.255.255\t0\tNone\tNot routed",
    "198.51.100.0\t198.51.100.127\t64500\tNL\tEXAMPLE-HOSTING",
    "198.51.100.128\t198.51.100.255\t64501\tBR\tEXAMPLE-TELECOM",
    "203.0.113.0\t203.0.113.255\t64502\tCN\tEXAMPLE-CLOUD",
    "2001:db8::\t2001:db8:ffff:ffff:ffff:ffff:ffff:ffff\t64503\tUS\tEXAMPLE-V6",
]


def table():
    from honeylab.origins import OriginTable

    return OriginTable(filter(None, map(parse_range, TABLE_LINES)))


@pytest.mark.parametrize(
    ("address", "asn"),
    [
        ("198.51.100.0", 64500),
        ("198.51.100.127", 64500),
        ("198.51.100.128", 64501),
        ("203.0.113.7", 64502),
        ("2001:db8::42", 64503),
        ("::ffff:203.0.113.7", 64502),
    ],
)
def test_lookup(address, asn):
    assert table().lookup(address).asn == asn


@pytest.mark.parametrize("address", ["0.1.2.3", "192.0.2.1", "2001:db9::1", "not an ip", ""])
def test_no_origin(address):
    assert table().lookup(address) is None


def test_table_length():
    assert len(table()) == 5


def test_load_plain_and_gzipped(tmp_path):
    import gzip

    from honeylab.origins import LoadStats, load_table

    text = "\n".join([*TABLE_LINES, "garbage", ""]) + "\n"
    (tmp_path / "plain.tsv").write_text(text)
    (tmp_path / "packed.tsv.gz").write_bytes(gzip.compress(text.encode()))
    for name in ("plain.tsv", "packed.tsv.gz"):
        stats = LoadStats()
        t = load_table(tmp_path / name, stats)
        assert len(t) == 5 and t.lookup("203.0.113.7").asn == 64502
        assert (stats.lines, stats.skipped) == (7, 2)


def test_over_long_line_is_skipped(tmp_path):
    from honeylab.origins import LoadStats, load_table

    (tmp_path / "t.tsv").write_text(
        TABLE_LINES[1] + "\n" + "x" * 5000 + "\n" + TABLE_LINES[3] + "\n"
    )
    stats = LoadStats()
    assert len(load_table(tmp_path / "t.tsv", stats)) == 2 and stats.skipped == 1


@pytest.mark.parametrize("content", [b"", b"garbage\nmore garbage\n", b"\x1f\x8b broken gzip"])
def test_unusable_tables_raise(tmp_path, content):
    from honeylab.origins import TableError, load_table

    (tmp_path / "t.tsv").write_bytes(content)
    with pytest.raises(TableError):
        load_table(tmp_path / "t.tsv")


def test_missing_table_raises(tmp_path):
    from honeylab.origins import TableError, load_table

    with pytest.raises(TableError, match="can't read missing.tsv"):
        load_table(tmp_path / "missing.tsv")


def test_oversized_table_raises(tmp_path, monkeypatch):
    from honeylab import origins

    monkeypatch.setattr(origins, "MAX_TABLE_BYTES", 100)
    (tmp_path / "t.tsv").write_text("\n".join(TABLE_LINES * 10))
    with pytest.raises(origins.TableError, match="over"):
        origins.load_table(tmp_path / "t.tsv")


def test_endless_line_counts_against_the_cap(tmp_path, monkeypatch):
    from honeylab import origins

    monkeypatch.setattr(origins, "MAX_TABLE_BYTES", 50_000)
    (tmp_path / "t.tsv").write_text(TABLE_LINES[1] + "\n" + "x" * 200_000)
    with pytest.raises(origins.TableError, match="over"):
        origins.load_table(tmp_path / "t.tsv")


def test_table_path_order(tmp_path, monkeypatch):
    from pathlib import Path

    from honeylab.origins import TABLE_ENV, table_path

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv(TABLE_ENV, raising=False)
    assert table_path() is None
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "ip2asn-combined.tsv.gz").write_bytes(b"x")
    assert table_path() == Path("data") / "ip2asn-combined.tsv.gz"
    monkeypatch.setenv(TABLE_ENV, "/elsewhere/t.tsv")
    assert table_path() == Path("/elsewhere/t.tsv")
    assert table_path(Path("given.tsv")) == Path("given.tsv")


def test_count_by_network_and_country():
    from helpers import make_session

    from honeylab.origins import count_by

    def s(ip, logins=()):
        x = make_session(logins=list(logins))
        x.src_ip = ip
        return x

    sessions = [
        s("198.51.100.1", [("root", "a", False), ("root", "root", True)]),
        s("198.51.100.1"),
        s("198.51.100.2"),
        s("203.0.113.7", [("admin", "admin", False)]),
        s("192.0.2.9"),  # not in the table
    ]
    by_asn = count_by(sessions, table())
    top = by_asn[0]
    assert (top.key, top.country, top.sessions, top.sources) == (
        "AS64500 EXAMPLE-HOSTING",
        "NL",
        3,
        2,
    )
    assert (top.login_attempts, top.logged_in) == (2, 1)
    assert [c.key for c in by_asn] == [
        "AS64500 EXAMPLE-HOSTING",
        "AS64502 EXAMPLE-CLOUD",
        "unknown",
    ]
    assert [c.key for c in count_by(sessions, table(), by="country")] == ["NL", "CN", "unknown"]


def test_count_by_rejects_unknown_grouping():
    from honeylab.origins import count_by

    with pytest.raises(ValueError):
        count_by([], table(), by="city")
