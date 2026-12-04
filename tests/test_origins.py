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
