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
