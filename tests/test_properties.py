"""
Property-based tests using the hypothesis library.

Thousands of random IPv4/IPv6 networks are compared against Python's
``ipaddress`` module as the source of truth.  Any divergence between
subnet_core and stdlib is a bug.
"""
from __future__ import annotations

import ipaddress

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

import subnet_core as core


# ---------------------------------------------------------------------------
# Strategies
# ---------------------------------------------------------------------------


@st.composite
def ipv4_cidr(draw, max_prefix: int = 32) -> str:
    pfx = draw(st.integers(min_value=0, max_value=max_prefix))
    octets = draw(st.lists(st.integers(0, 255), min_size=4, max_size=4))
    return f"{octets[0]}.{octets[1]}.{octets[2]}.{octets[3]}/{pfx}"


@st.composite
def ipv6_cidr(draw, max_prefix: int = 128) -> str:
    pfx = draw(st.integers(min_value=0, max_value=max_prefix))
    words = draw(st.lists(st.integers(0, 65535), min_size=8, max_size=8))
    addr = ":".join(format(w, "04x") for w in words)
    return f"{addr}/{pfx}"


_SETTINGS = dict(
    max_examples=500,
    suppress_health_check=[HealthCheck.too_slow],
)


# ---------------------------------------------------------------------------
# subnet_info — IPv4 vs stdlib
# ---------------------------------------------------------------------------


@given(ipv4_cidr())
@settings(**_SETTINGS)
def test_ipv4_network_address_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.subnet_info(cidr)["network_address"] == str(net.network_address)


@given(ipv4_cidr())
@settings(**_SETTINGS)
def test_ipv4_broadcast_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.subnet_info(cidr)["broadcast_address"] == str(net.broadcast_address)


@given(ipv4_cidr())
@settings(**_SETTINGS)
def test_ipv4_total_addresses_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.subnet_info(cidr)["total_addresses"] == net.num_addresses


@given(ipv4_cidr())
@settings(**_SETTINGS)
def test_ipv4_subnet_mask_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.subnet_info(cidr)["subnet_mask"] == str(net.netmask)


@given(ipv4_cidr())
@settings(**_SETTINGS)
def test_ipv4_verified_flag_always_true(cidr: str) -> None:
    assert core.subnet_info(cidr)["ipaddress_verified"] is True


@given(ipv4_cidr())
@settings(**_SETTINGS)
def test_ipv4_prefix_length_roundtrips(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.subnet_info(cidr)["prefix_length"] == net.prefixlen


@given(ipv4_cidr())
@settings(**_SETTINGS)
def test_ipv4_private_flag_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.subnet_info(cidr)["is_private"] == net.is_private


# ---------------------------------------------------------------------------
# subnet_info — IPv6 vs stdlib
# ---------------------------------------------------------------------------


@given(ipv6_cidr())
@settings(**_SETTINGS)
def test_ipv6_network_address_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.subnet_info(cidr)["network_address"] == str(net.network_address)


@given(ipv6_cidr())
@settings(**_SETTINGS)
def test_ipv6_total_addresses_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.subnet_info(cidr)["total_addresses"] == net.num_addresses


@given(ipv6_cidr())
@settings(**_SETTINGS)
def test_ipv6_broadcast_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.subnet_info(cidr)["broadcast_address"] == str(net.broadcast_address)


# ---------------------------------------------------------------------------
# ipv6_info vs stdlib
# ---------------------------------------------------------------------------


@given(ipv6_cidr())
@settings(**_SETTINGS)
def test_ipv6_info_total_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.ipv6_info(cidr)["total_addresses"] == net.num_addresses


@given(ipv6_cidr())
@settings(**_SETTINGS)
def test_ipv6_info_network_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.ipv6_info(cidr)["network_address"] == str(net.network_address)


@given(ipv6_cidr())
@settings(**_SETTINGS)
def test_ipv6_info_last_address_matches_stdlib(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    assert core.ipv6_info(cidr)["last_address"] == str(net.broadcast_address)


@given(ipv6_cidr(max_prefix=64))
@settings(**_SETTINGS)
def test_ipv6_info_slash64_count(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    expected = 2 ** (64 - net.prefixlen)
    assert core.ipv6_info(cidr)["num_slash64s"] == expected


@given(ipv6_cidr())
@settings(**_SETTINGS)
def test_ipv6_info_always_verified(cidr: str) -> None:
    assert core.ipv6_info(cidr)["ipaddress_verified"] is True


@given(ipv6_cidr())
@settings(**_SETTINGS)
def test_ipv6_info_expanded_is_39_chars(cidr: str) -> None:
    result = core.ipv6_info(cidr)
    # Fully expanded IPv6: 32 hex + 7 colons = 39 chars
    assert len(result["network_address_expanded"]) == 39


# ---------------------------------------------------------------------------
# split_network — coverage and no-overlap
# ---------------------------------------------------------------------------


@given(ipv4_cidr(max_prefix=28))
@settings(**_SETTINGS)
def test_split_ipv4_covers_full_range(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    new_pfx = net.prefixlen + 2
    if new_pfx > 32:
        return
    subnets = [ipaddress.ip_network(s) for s in core.split_network(cidr, prefix=new_pfx)]
    assert sum(n.num_addresses for n in subnets) == net.num_addresses


@given(ipv4_cidr(max_prefix=24))
@settings(**_SETTINGS)
def test_split_ipv4_no_overlap(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    new_pfx = net.prefixlen + 2
    if new_pfx > 32:
        return
    subnets = [ipaddress.ip_network(s) for s in core.split_network(cidr, prefix=new_pfx)]
    for i in range(len(subnets)):
        for j in range(i + 1, len(subnets)):
            assert not subnets[i].overlaps(subnets[j])


# ---------------------------------------------------------------------------
# summarize_networks — summary always contains all inputs
# ---------------------------------------------------------------------------


@given(ipv4_cidr(max_prefix=28))
@settings(**_SETTINGS)
def test_summarize_contains_all_inputs(cidr: str) -> None:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.prefixlen < 2:
        return
    # Use two adjacent subnets as inputs
    halves = list(net.subnets(prefixlen_diff=1))[:2]
    result = core.summarize_networks([str(h) for h in halves])
    summary = ipaddress.ip_network(result["summary"])
    for h in halves:
        assert h.subnet_of(summary)


# ---------------------------------------------------------------------------
# ptr_record — always matches stdlib
# ---------------------------------------------------------------------------


@given(st.lists(st.integers(0, 255), min_size=4, max_size=4))
@settings(**_SETTINGS)
def test_ptr_ipv4_matches_stdlib(octets: list[int]) -> None:
    addr_str = ".".join(str(o) for o in octets)
    expected = ipaddress.IPv4Address(addr_str).reverse_pointer
    assert core.ptr_record(addr_str)["ptr"] == expected


@given(st.lists(st.integers(0, 65535), min_size=8, max_size=8))
@settings(**_SETTINGS)
def test_ptr_ipv6_matches_stdlib(words: list[int]) -> None:
    addr_str = ":".join(format(w, "04x") for w in words)
    expected = ipaddress.IPv6Address(addr_str).reverse_pointer
    assert core.ptr_record(addr_str)["ptr"] == expected


# ---------------------------------------------------------------------------
# ipv6_eui64 — address always inside the declared /64
# ---------------------------------------------------------------------------


@given(
    st.lists(st.integers(0, 255), min_size=6, max_size=6),
    st.lists(st.integers(0, 65535), min_size=4, max_size=4),
)
@settings(**_SETTINGS)
def test_eui64_address_inside_64(mac_bytes: list[int], prefix_words: list[int]) -> None:
    mac = ":".join(f"{b:02x}" for b in mac_bytes)
    # Build a /64 from the first 4 words
    net_str = ":".join(format(w, "04x") for w in prefix_words) + "::/64"
    result = core.ipv6_eui64(net_str, mac)
    addr = ipaddress.IPv6Address(result["address"])
    net = ipaddress.IPv6Network(net_str)
    assert addr in net


@given(st.lists(st.integers(0, 255), min_size=6, max_size=6))
@settings(**_SETTINGS)
def test_eui64_fffe_always_inserted(mac_bytes: list[int]) -> None:
    mac = ":".join(f"{b:02x}" for b in mac_bytes)
    result = core.ipv6_eui64("2001:db8::/64", mac)
    assert "ff:fe" in result["eui64_bytes"]
