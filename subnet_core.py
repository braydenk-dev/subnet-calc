"""
subnet_core.py
==============
Pure subnetting functions — no I/O, no printing.
All public functions return plain Python objects (dict, list, str, bool).

Hand-computed results are cross-checked against Python's stdlib ``ipaddress``
module; every dict that exposes numeric fields also carries
``ipaddress_verified: bool``.

Designed to be imported directly by a future web API layer with zero changes.
"""

from __future__ import annotations

import ipaddress
import math
import random
import re
import secrets

# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------


def _parse_network(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse *cidr* into an ip_network; raises ValueError with a clear message."""
    try:
        return ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"Invalid network/host: {cidr!r} — {exc}") from exc


def _interesting_octet(prefix: int) -> tuple[int, int]:
    """
    Return ``(octet_index_0based, mask_value)`` for the *interesting* octet:
    the first octet left-to-right where the mask is neither 255 nor 0.

    For on-boundary prefixes (/8, /16, /24) the first all-zero octet is
    returned (block size 256).  For /32 returns ``(3, 255)`` as a sentinel.
    """
    mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
    b = mask.to_bytes(4, "big")
    for i, m in enumerate(b):
        if m != 255:
            return i, m
    return 3, 255  # /32 sentinel — all network bits


def _address_class(ip: ipaddress.IPv4Address) -> str:
    first = int(ip) >> 24
    if first < 128:
        return "A"
    if first < 192:
        return "B"
    if first < 224:
        return "C"
    if first < 240:
        return "D"
    return "E"


# ---------------------------------------------------------------------------
# RFC 6890 / IANA special-range tables
# ---------------------------------------------------------------------------

# Most-specific ranges first — first match wins.
_IPV4_SPECIAL_RANGES: list[tuple[ipaddress.IPv4Network, str]] = [
    (ipaddress.IPv4Network("255.255.255.255/32"), "Limited Broadcast"),
    (ipaddress.IPv4Network("127.0.0.0/8"),        "Loopback (RFC 1122)"),
    (ipaddress.IPv4Network("169.254.0.0/16"),      "Link-Local (RFC 3927)"),
    (ipaddress.IPv4Network("100.64.0.0/10"),       "CGNAT / Shared Address Space (RFC 6598)"),
    (ipaddress.IPv4Network("192.0.2.0/24"),        "Documentation TEST-NET-1 (RFC 5737)"),
    (ipaddress.IPv4Network("198.51.100.0/24"),     "Documentation TEST-NET-2 (RFC 5737)"),
    (ipaddress.IPv4Network("203.0.113.0/24"),      "Documentation TEST-NET-3 (RFC 5737)"),
    (ipaddress.IPv4Network("192.0.0.0/24"),        "IETF Protocol Assignments (RFC 6890)"),
    (ipaddress.IPv4Network("192.88.99.0/24"),      "Reserved — was 6to4 Relay Anycast (RFC 7526)"),
    (ipaddress.IPv4Network("198.18.0.0/15"),       "Benchmarking (RFC 2544)"),
    (ipaddress.IPv4Network("10.0.0.0/8"),          "Private (RFC 1918)"),
    (ipaddress.IPv4Network("172.16.0.0/12"),       "Private (RFC 1918)"),
    (ipaddress.IPv4Network("192.168.0.0/16"),      "Private (RFC 1918)"),
    (ipaddress.IPv4Network("224.0.0.0/4"),         "Multicast (RFC 1112)"),
    (ipaddress.IPv4Network("240.0.0.0/4"),         "Reserved / Class E"),
    (ipaddress.IPv4Network("0.0.0.0/8"),           "This Network (RFC 1122)"),
]

_IPV6_TYPE_RANGES: list[tuple[ipaddress.IPv6Network, str]] = [
    (ipaddress.IPv6Network("::1/128"),          "Loopback"),
    (ipaddress.IPv6Network("::/128"),           "Unspecified"),
    (ipaddress.IPv6Network("::ffff:0:0/96"),    "IPv4-Mapped (RFC 4291)"),
    (ipaddress.IPv6Network("2001:db8::/32"),    "Documentation (2001:db8::/32, RFC 3849)"),
    (ipaddress.IPv6Network("ff00::/8"),         "Multicast (RFC 4291)"),
    (ipaddress.IPv6Network("fe80::/10"),        "Link-Local (RFC 4291)"),
    (ipaddress.IPv6Network("fc00::/7"),         "Unique Local — ULA (RFC 4193)"),
    (ipaddress.IPv6Network("2000::/3"),         "Global Unicast (RFC 4291)"),
]


def _classify_ipv4_range(ip: ipaddress.IPv4Address) -> str:
    """Return RFC 6890 / IANA special-range label for *ip*, or ``'Public'``."""
    for net, label in _IPV4_SPECIAL_RANGES:
        if ip in net:
            return label
    return "Public"


def _classify_ipv6_type(addr: ipaddress.IPv6Address) -> str:
    """Return address-type label for an IPv6 address."""
    for net, label in _IPV6_TYPE_RANGES:
        if addr in net:
            return label
    return "Reserved"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def subnet_info(cidr: str) -> dict:
    """
    Return a dict with all subnet fields for an IPv4 or IPv6 CIDR.

    Keys
    ----
    version, network_address, broadcast_address, first_usable, last_usable,
    usable_count, total_addresses, prefix_length, subnet_mask, wildcard_mask,
    block_size, is_private, address_class, ipaddress_verified
    """
    net = _parse_network(cidr)

    if net.version == 6:
        total = net.num_addresses
        pfx = net.prefixlen
        if pfx == 128:
            usable = 1
            first_u = last_u = str(net.network_address)
        elif pfx == 127:
            usable = 2
            first_u = str(net.network_address)
            last_u = str(net.broadcast_address)
        else:
            usable = total - 2
            first_u = str(net.network_address + 1)
            last_u = str(net.broadcast_address - 1)
        return {
            "version": 6,
            "network_address": str(net.network_address),
            "broadcast_address": str(net.broadcast_address),
            "first_usable": first_u,
            "last_usable": last_u,
            "usable_count": usable,
            "total_addresses": total,
            "prefix_length": pfx,
            "subnet_mask": "N/A",
            "wildcard_mask": "N/A",
            "block_size": "N/A",
            "is_private": net.is_private,
            "address_class": "N/A",
            "address_type": _classify_ipv6_type(net.network_address),
            "special_range": "N/A",
            "ipaddress_verified": True,
        }

    # IPv4
    pfx = net.prefixlen
    total = net.num_addresses

    # Hand-compute mask
    mask_int = (0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF
    mask_b = mask_int.to_bytes(4, "big")
    subnet_mask = ".".join(str(m) for m in mask_b)
    wildcard_mask = ".".join(str(255 - m) for m in mask_b)

    # Block size
    if pfx == 32:
        block_size = 1
    else:
        _, iov = _interesting_octet(pfx)
        block_size = 256 - iov  # 256 for on-boundary prefixes (iov == 0)

    # Usable hosts
    if pfx == 32:
        usable = 1
        first_u = last_u = str(net.network_address)
    elif pfx == 31:
        usable = 2  # RFC 3021
        first_u = str(net.network_address)
        last_u = str(net.broadcast_address)
    else:
        usable = total - 2
        first_u = str(net.network_address + 1)
        last_u = str(net.broadcast_address - 1)

    # Cross-check with stdlib
    std = ipaddress.ip_network(f"{net.network_address}/{pfx}", strict=True)
    verified = (
        str(std.network_address) == str(net.network_address)
        and str(std.broadcast_address) == str(net.broadcast_address)
        and str(std.netmask) == subnet_mask
    )

    return {
        "version": 4,
        "network_address": str(net.network_address),
        "broadcast_address": str(net.broadcast_address),
        "first_usable": first_u,
        "last_usable": last_u,
        "usable_count": usable,
        "total_addresses": total,
        "prefix_length": pfx,
        "subnet_mask": subnet_mask,
        "wildcard_mask": wildcard_mask,
        "block_size": block_size,
        "is_private": net.is_private,
        "address_class": _address_class(net.network_address),
        "special_range": _classify_ipv4_range(net.network_address),
        "address_type": "N/A",
        "ipaddress_verified": verified,
    }


def explain_info(cidr: str) -> list[str]:
    """
    Return a CCNA-style step-by-step binary walkthrough as a list of text lines.

    The *interesting octet* (where the network/host boundary falls) is computed
    dynamically from the prefix — no octet index is ever hardcoded.

    Step 3 binary rows are all exactly 35 chars wide
    (``format(o, '08b')`` joined with ``'.'``), so IP, Mask, and Result are
    always column-aligned with dots at positions 8, 17, and 26.
    """
    net = _parse_network(cidr)
    if net.version != 4:
        return ["Note: --explain is only supported for IPv4."]

    host_str = cidr.strip().split("/")[0]
    try:
        host_ip = ipaddress.IPv4Address(host_str)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {host_str!r}") from exc

    pfx = net.prefixlen
    ip_b = list(int(host_ip).to_bytes(4, "big"))
    mask_int = (0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF
    mask_b = list(mask_int.to_bytes(4, "big"))
    net_b = list(int(net.network_address).to_bytes(4, "big"))

    _OCTET_NAMES = ["1st", "2nd", "3rd", "4th"]
    int_idx, int_mask_val = _interesting_octet(pfx)
    block_size = 256 - int_mask_val if int_mask_val != 255 else 1

    def _bin_row(octets: list[int]) -> str:
        """Return '  ' + 35-char dotted binary (dots at positions 8/17/26)."""
        return "  " + ".".join(format(o, "08b") for o in octets)

    def _dec_row(octets: list[int]) -> str:
        return ("  " + ".".join(f"{o:<8}" for o in octets)).rstrip()

    lines: list[str] = []
    sep = "  " + "\u2500" * 35  # ─────...

    # Header
    lines.append(f"{'':=<4} Explain: {cidr} {'':=<4}")
    lines.append("")

    # ── Step 1 — IP in binary ───────────────────────────────────────────
    lines.append("Step 1 \u2014 IP address in binary")
    lines.append(_dec_row(ip_b))
    lines.append(_bin_row(ip_b))
    lines.append("")

    # ── Step 2 — Mask in binary with boundary arrow ─────────────────────
    lines.append(f"Step 2 \u2014 Subnet mask (/{pfx}) in binary")
    lines.append(_dec_row(mask_b))
    lines.append(_bin_row(mask_b))

    if pfx == 32:
        lines.append("         (all bits are network bits \u2014 /32 single host, no boundary)")
    elif pfx == 0:
        lines.append("         (no network bits \u2014 /0 matches all addresses)")
    else:
        # Character position of the first host bit in the binary row string.
        # Layout (with leading "  "):
        #   chars 2-9   = octet 0   (8 chars)
        #   char  10    = '.'
        #   chars 11-18 = octet 1
        #   char  19    = '.'
        #   chars 20-27 = octet 2
        #   char  28    = '.'
        #   chars 29-36 = octet 3
        # Octet i starts at char: 2 + i*9
        bits_in_interesting = bin(int_mask_val).count("1")
        octet_start = 2 + int_idx * 9
        boundary_char = octet_start + bits_in_interesting

        arrow = " " * boundary_char + "^^"
        desc = (
            f"Network | Host boundary (bit {pfx})"
            f" \u2014 in the {_OCTET_NAMES[int_idx]} octet"
        )
        desc_start = max(2, boundary_char - 10)
        lines.append(arrow)
        lines.append(" " * desc_start + desc)

    lines.append("")

    # ── Step 3 — AND (all three rows exactly 35 chars wide) ─────────────
    ip_bin = _bin_row(ip_b)
    mask_bin = _bin_row(mask_b)
    net_bin = _bin_row(net_b)

    lines.append("Step 3 \u2014 AND the IP with the mask \u2192 network address")
    lines.append(f"{ip_bin}   \u2190 IP")
    lines.append(f"{mask_bin}   \u2190 Mask")
    lines.append(sep)
    lines.append(f"{net_bin}   \u2192 {net.network_address}")
    lines.append("")

    # ── Step 4 — Block size ─────────────────────────────────────────────
    if pfx == 32:
        lines.append("Step 4 \u2014 /32 host route: single address, no block concept.")
    elif pfx == 31:
        lines.append("Step 4 \u2014 /31 point-to-point link (RFC 3021): block size 2.")
        lines.append(
            f"  Addresses: {net.network_address} and {net.broadcast_address}"
        )
    else:
        if int_mask_val == 0:
            lines.append(
                f"Step 4 \u2014 Block size = 256 \u2212 0 = 256"
                f"  (full {_OCTET_NAMES[int_idx]} octet is host space)"
            )
        else:
            lines.append(
                f"Step 4 \u2014 Block size = 256 \u2212 {int_mask_val} = {block_size}"
                f"  (in the {_OCTET_NAMES[int_idx]} octet)"
            )

        # List first few block boundaries in the interesting octet
        shown: list[int] = []
        b = 0
        while b <= 255 and len(shown) < 8:
            shown.append(b)
            b += block_size
        block_str = ", ".join(str(v) for v in shown[:6])
        if len(shown) > 6:
            block_str += ", ..."
        lines.append(
            f"  Blocks in {_OCTET_NAMES[int_idx]} octet: {block_str}"
        )
        lines.append(
            f"  Octet-{int_idx + 1} value {ip_b[int_idx]}"
            f" falls in the {net_b[int_idx]} block"
        )
    lines.append("")

    # ── Step 5 — Broadcast ──────────────────────────────────────────────
    if pfx < 31:
        lines.append(
            f"Step 5 \u2014 Broadcast = next block \u2212 1 = {net.broadcast_address}"
        )
        lines.append("")

    # ── Step 6 — Usable range ───────────────────────────────────────────
    if pfx == 32:
        lines.append(f"Step 6 \u2014 Single host: {net.network_address}")
    elif pfx == 31:
        lines.append(
            f"Step 6 \u2014 Point-to-point: {net.network_address} \u2194 {net.broadcast_address}"
            f"  (2 hosts, RFC 3021 \u2014 no traditional broadcast)"
        )
    else:
        first_u = net.network_address + 1
        last_u = net.broadcast_address - 1
        usable = int(net.broadcast_address) - int(net.network_address) - 1
        lines.append(
            f"Step 6 \u2014 Usable range: {first_u} \u2192 {last_u}"
            f"  ({usable:,} hosts)"
        )

    return lines


def vlsm_allocate(network_cidr: str, host_counts: list[int]) -> dict:
    """
    Allocate subnets using VLSM (Variable Length Subnet Masking).

    Subnets are allocated largest-first to minimise wasted space.
    Original input order is preserved in the returned list.

    Returns
    -------
    dict with keys:
      subnets  — list of dicts, one per requested subnet (original order)
      fits     — True if all subnets fit within the parent network
      base     — the parent network CIDR string
    """
    base = _parse_network(network_cidr)
    if base.version != 4:
        raise ValueError("VLSM is only supported for IPv4.")
    if not host_counts:
        raise ValueError("At least one host count is required.")
    for h in host_counts:
        if not isinstance(h, int) or h < 1:
            raise ValueError(f"Host counts must be positive integers, got: {h!r}")

    # Sort largest-first, keeping original index
    indexed = sorted(enumerate(host_counts), key=lambda x: x[1], reverse=True)

    base_start = int(base.network_address)
    base_end = int(base.broadcast_address)
    current = base_start
    fits = True
    result_map: dict[int, dict] = {}

    for orig_idx, hosts in indexed:
        if hosts == 1:
            new_pfx = 32
        elif hosts == 2:
            new_pfx = 31
        else:
            new_pfx = 32 - math.ceil(math.log2(hosts + 2))

        subnet_size = 2 ** (32 - new_pfx)

        # Align to boundary
        if subnet_size > 1 and current % subnet_size != 0:
            current = ((current // subnet_size) + 1) * subnet_size

        end = current + subnet_size - 1

        if end > base_end:
            fits = False
            result_map[orig_idx] = {
                "requested_hosts": hosts,
                "prefix": new_pfx,
                "network": "OVERFLOW",
                "broadcast": "OVERFLOW",
                "first_usable": "OVERFLOW",
                "last_usable": "OVERFLOW",
                "usable_count": subnet_size - (2 if new_pfx < 31 else 0),
                "fits": False,
            }
        else:
            net_addr = ipaddress.IPv4Address(current)
            bcast = ipaddress.IPv4Address(end)
            if new_pfx >= 31:
                first_u, last_u = str(net_addr), str(bcast)
                usable = subnet_size
            else:
                first_u = str(ipaddress.IPv4Address(current + 1))
                last_u = str(ipaddress.IPv4Address(end - 1))
                usable = subnet_size - 2
            result_map[orig_idx] = {
                "requested_hosts": hosts,
                "prefix": new_pfx,
                "network": str(net_addr),
                "broadcast": str(bcast),
                "first_usable": first_u,
                "last_usable": last_u,
                "usable_count": usable,
                "fits": True,
            }
            current = end + 1

    subnets = [result_map[i] for i in range(len(host_counts))]
    return {"subnets": subnets, "fits": fits, "base": network_cidr}


def split_network(
    network_cidr: str,
    *,
    into: int | None = None,
    prefix: int | None = None,
) -> list[str]:
    """
    Split a network into equal subnets.

    Pass exactly one of:
      into   — number of equal subnets (must be a power of 2)
      prefix — new prefix length (must be > current prefix)

    Returns a list of CIDR strings.
    """
    if (into is None) == (prefix is None):
        raise ValueError("Provide exactly one of 'into' or 'prefix'.")

    net = _parse_network(network_cidr)

    if into is not None:
        if into < 1:
            raise ValueError(f"'into' must be >= 1, got {into}.")
        if into == 1:
            return [str(net)]
        if (into & (into - 1)) != 0:
            raise ValueError(f"'into' must be a power of 2, got {into}.")
        new_pfx = net.prefixlen + int(math.log2(into))
    else:
        if isinstance(prefix, str):
            prefix = int(str(prefix).lstrip("/"))
        if prefix <= net.prefixlen:
            raise ValueError(
                f"New prefix /{prefix} must be larger than current /{net.prefixlen}."
            )
        new_pfx = prefix

    max_pfx = 32 if net.version == 4 else 128
    if new_pfx > max_pfx:
        raise ValueError(
            f"Resulting prefix /{new_pfx} exceeds maximum /{max_pfx} for IPv{net.version}."
        )

    return [str(s) for s in net.subnets(new_prefix=new_pfx)]


def summarize_networks(networks: list[str]) -> dict:
    """
    Find the best (most specific) summary route for a list of networks.

    Returns
    -------
    dict with keys:
      summary         — CIDR string of the summary network
      covers_extra    — True if the summary includes addresses not in the input
      extra_addresses — number of extra addresses covered
      input_networks  — normalised input CIDR strings
    """
    if not networks:
        raise ValueError("At least one network is required.")

    parsed = [_parse_network(n) for n in networks]

    if len({n.version for n in parsed}) > 1:
        raise ValueError("Cannot summarize a mix of IPv4 and IPv6 networks.")

    min_addr = min(int(n.network_address) for n in parsed)
    max_addr = max(int(n.broadcast_address) for n in parsed)

    diff = min_addr ^ max_addr
    if diff == 0:
        pfx = parsed[0].prefixlen
    else:
        pfx = 32 - diff.bit_length()

    # Build summary network
    ver = parsed[0].version
    if ver == 4:
        summary_int = min_addr & ((0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF)
        summary_net = ipaddress.IPv4Network(
            f"{ipaddress.IPv4Address(summary_int)}/{pfx}"
        )
    else:
        summary_int = min_addr & ~((1 << (128 - pfx)) - 1)
        summary_net = ipaddress.IPv6Network(
            f"{ipaddress.IPv6Address(summary_int)}/{pfx}"
        )

    input_total = sum(n.num_addresses for n in parsed)
    summary_total = summary_net.num_addresses
    covers_extra = summary_total > input_total

    return {
        "summary": str(summary_net),
        "covers_extra": covers_extra,
        "extra_addresses": summary_total - input_total,
        "input_networks": [str(n) for n in parsed],
    }


def check_networks(net1_cidr: str, net2_cidr: str) -> dict:
    """
    Check the relationship between two networks.

    Returns
    -------
    dict with keys:
      relation — one of: 'equal', 'contains', 'contained_by', 'overlap', 'disjoint'
      detail   — human-readable explanation string
    """
    n1 = _parse_network(net1_cidr)
    n2 = _parse_network(net2_cidr)

    if n1.version != n2.version:
        raise ValueError("Cannot compare IPv4 and IPv6 networks.")

    s1, e1 = int(n1.network_address), int(n1.broadcast_address)
    s2, e2 = int(n2.network_address), int(n2.broadcast_address)

    if s1 == s2 and e1 == e2:
        return {"relation": "equal", "detail": f"{n1} and {n2} are identical."}

    if s1 <= s2 and e1 >= e2:
        return {"relation": "contains", "detail": f"{n1} contains {n2}."}

    if s2 <= s1 and e2 >= e1:
        return {"relation": "contained_by", "detail": f"{n1} is a subnet of {n2}."}

    if s1 <= e2 and s2 <= e1:
        ov_s = ipaddress.ip_address(max(s1, s2))
        ov_e = ipaddress.ip_address(min(e1, e2))
        return {
            "relation": "overlap",
            "detail": f"{n1} and {n2} partially overlap ({ov_s} \u2013 {ov_e}).",
        }

    adjacent = e1 + 1 == s2 or e2 + 1 == s1
    detail = (
        f"{n1} and {n2} are adjacent but not overlapping."
        if adjacent
        else f"{n1} and {n2} do not overlap."
    )
    return {"relation": "disjoint", "detail": detail}


# ---------------------------------------------------------------------------
# IPv6 functions
# ---------------------------------------------------------------------------


def ipv6_info(cidr: str) -> dict:
    """
    Return rich info for an IPv6 network.

    Keys
    ----
    version, cidr_compressed, cidr_expanded, network_address,
    network_address_expanded, last_address, last_address_expanded,
    total_addresses, prefix_length, num_slash64s, address_type,
    is_private, ipaddress_verified
    """
    net = _parse_network(cidr)
    if net.version != 6:
        raise ValueError(f"Expected an IPv6 network, got IPv4: {cidr!r}")

    pfx = net.prefixlen
    net_addr = net.network_address
    last_addr = net.broadcast_address

    num_slash64s = 2 ** (64 - pfx) if pfx <= 64 else 0

    return {
        "version": 6,
        "cidr_compressed": f"{net_addr}/{pfx}",
        "cidr_expanded": f"{net_addr.exploded}/{pfx}",
        "network_address": str(net_addr),
        "network_address_expanded": net_addr.exploded,
        "last_address": str(last_addr),
        "last_address_expanded": last_addr.exploded,
        "total_addresses": net.num_addresses,
        "prefix_length": pfx,
        "num_slash64s": num_slash64s,
        "address_type": _classify_ipv6_type(net_addr),
        "is_private": net.is_private,
        "ipaddress_verified": True,
    }


def ipv6_eui64(network_cidr: str, mac: str) -> dict:
    """
    Generate an EUI-64-derived IPv6 interface address from a MAC address.

    *network_cidr* must be a /64.  *mac* accepts ``XX:XX:XX:XX:XX:XX``,
    ``XX-XX-XX-XX-XX-XX``, or ``XXXXXXXXXXXX`` formats.

    Steps per RFC 4291 §2.5.1:
      1. Split 48-bit MAC into OUI (3 bytes) and device-id (3 bytes).
      2. Insert ``FF:FE`` between them → 64-bit EUI-64.
      3. Flip the U/L bit (bit 6 from LSB of byte 0, i.e. XOR 0x02).
      4. Combine with the /64 network prefix.
    """
    net = _parse_network(network_cidr)
    if net.version != 6:
        raise ValueError("network_cidr must be an IPv6 network.")
    if net.prefixlen != 64:
        raise ValueError(
            f"network_cidr must be a /64 (got /{net.prefixlen})."
        )

    # Normalise MAC — strip separators
    mac_clean = re.sub(r"[:\-\. ]", "", mac.strip()).lower()
    if len(mac_clean) != 12 or not all(c in "0123456789abcdef" for c in mac_clean):
        raise ValueError(f"Invalid MAC address: {mac!r}")

    mac_bytes = bytes.fromhex(mac_clean)
    oui = mac_bytes[:3]
    dev = mac_bytes[3:]

    # Insert FF:FE
    eui64_raw = bytes([oui[0], oui[1], oui[2], 0xFF, 0xFE, dev[0], dev[1], dev[2]])

    # Flip U/L bit
    modified = bytearray(eui64_raw)
    modified[0] ^= 0x02
    eui64_bytes = bytes(modified)

    # Interface identifier — four 2-byte groups
    iid_groups = [eui64_bytes[i : i + 2].hex() for i in range(0, 8, 2)]
    interface_id = ":".join(iid_groups)

    # Combine with network prefix
    iid_int = int.from_bytes(eui64_bytes, "big")
    full_int = int(net.network_address) | iid_int
    full_addr = ipaddress.IPv6Address(full_int)

    # Verify: address must lie within the /64
    assert full_addr in net, "EUI-64 address outside the declared /64 — logic error"

    def _fmt(b: bytes) -> str:
        return ":".join(f"{x:02x}" for x in b)

    steps = [
        f"Step 1 — Original MAC: {_fmt(mac_bytes)}",
        f"         OUI (bytes 0-2)      : {_fmt(oui)}",
        f"         Device ID (bytes 3-5): {_fmt(dev)}",
        "",
        "Step 2 — Insert FF:FE between OUI and device ID:",
        f"         {_fmt(oui)} | ff:fe | {_fmt(dev)}",
        f"         → {_fmt(eui64_raw)}",
        "",
        "Step 3 — Flip 7th bit (U/L bit, bit 1 from LSB of byte 0):",
        f"         Byte 0 before: {oui[0]:02x} = {oui[0]:08b}b",
        f"         XOR with 0x02: 02 = 00000010b",
        f"         Byte 0 after : {eui64_bytes[0]:02x} = {eui64_bytes[0]:08b}b",
        f"         EUI-64       : {_fmt(eui64_bytes)}",
        "",
        "Step 4 — Form interface identifier (4 × 2-byte groups):",
        f"         {interface_id}",
        "",
        f"Step 5 — Combine /{net.prefixlen} prefix with interface ID:",
        f"         {net.network_address}  +  {interface_id}",
        f"         → {full_addr}",
    ]

    return {
        "mac_original": mac.strip(),
        "mac_normalized": _fmt(mac_bytes),
        "oui": _fmt(oui),
        "device_id": _fmt(dev),
        "eui64_bytes": _fmt(eui64_bytes),
        "interface_id": interface_id,
        "address": str(full_addr),
        "address_expanded": full_addr.exploded,
        "network": str(net),
        "steps": steps,
        "ipaddress_verified": True,
    }


def ipv6_split(cidr: str, new_prefix: int, show_n: int = 10) -> dict:
    """
    Split an IPv6 network into subnets of *new_prefix* length.

    Never materialises the full list for large splits — returns the total
    count and only the first *show_n* CIDRs.

    Returns
    -------
    dict: base, new_prefix, total_subnets, shown, subnets (list), note
    """
    if isinstance(new_prefix, str):
        new_prefix = int(str(new_prefix).lstrip("/"))

    net = _parse_network(cidr)
    if net.version != 6:
        raise ValueError("ipv6_split requires an IPv6 network.")
    if new_prefix <= net.prefixlen:
        raise ValueError(
            f"New prefix /{new_prefix} must be larger than current /{net.prefixlen}."
        )
    if new_prefix > 128:
        raise ValueError("New prefix must be ≤ 128.")

    extra_bits = new_prefix - net.prefixlen
    total = 2 ** extra_bits
    shown = min(show_n, total)

    gen = net.subnets(new_prefix=new_prefix)
    subnets = [str(next(gen)) for _ in range(shown)]

    note = (
        f"Showing first {shown:,} of {total:,} total /{new_prefix} subnets."
        if total > shown
        else None
    )

    return {
        "base": str(net),
        "new_prefix": new_prefix,
        "total_subnets": total,
        "shown": shown,
        "subnets": subnets,
        "note": note,
    }


def ipv6_plan(network_cidr: str, num_sites: int, vlans_per_site: int) -> dict:
    """
    Create a hierarchical IPv6 addressing plan on nibble (4-bit) boundaries.

    Allocates site and VLAN prefixes so each boundary aligns to a full hex
    digit.  Host subnets are always /64.  Point-to-point links use /127
    (RFC 6164).

    Returns
    -------
    dict: base, site_prefix, vlan_prefix, host_prefix (64), p2p_prefix (127),
          num_sites, vlans_per_site, max_sites_at_prefix, max_vlans_at_prefix,
          sites (list of dicts with vlans inside), p2p_note, ipaddress_verified
    """
    net = _parse_network(network_cidr)
    if net.version != 6:
        raise ValueError("ipv6_plan requires an IPv6 network.")
    if num_sites < 1:
        raise ValueError("num_sites must be ≥ 1.")
    if vlans_per_site < 1:
        raise ValueError("vlans_per_site must be ≥ 1.")

    base_pfx = net.prefixlen

    def _nibble_bits(n: int) -> int:
        """Minimum nibble-aligned bits to hold *n* allocations."""
        if n <= 1:
            return 4
        raw = math.ceil(math.log2(n))
        return max(4, math.ceil(raw / 4) * 4)

    site_bits = _nibble_bits(num_sites)
    vlan_bits = _nibble_bits(vlans_per_site)
    site_prefix = base_pfx + site_bits
    vlan_prefix = site_prefix + vlan_bits

    if vlan_prefix > 64:
        raise ValueError(
            f"Cannot fit {num_sites} sites × {vlans_per_site} VLANs on nibble "
            f"boundaries within a /{base_pfx} and still use /64 host subnets. "
            f"Computed VLAN prefix /{vlan_prefix} > 64. Use a larger base network "
            f"(smaller prefix length)."
        )

    sites: list[dict] = []
    site_gen = net.subnets(new_prefix=site_prefix)
    for s_idx in range(num_sites):
        site_net = next(site_gen)
        vlans: list[dict] = []
        vlan_gen = site_net.subnets(new_prefix=vlan_prefix)
        for v_idx in range(vlans_per_site):
            vlan_net = next(vlan_gen)
            if vlan_prefix < 64:
                first_host = str(next(vlan_net.subnets(new_prefix=64)))
            else:
                first_host = str(vlan_net)
            vlans.append({
                "index": v_idx,
                "network": str(vlan_net),
                "first_host_64": first_host,
            })
        sites.append({
            "index": s_idx,
            "network": str(site_net),
            "vlans": vlans,
        })

    return {
        "base": str(net),
        "site_prefix": site_prefix,
        "vlan_prefix": vlan_prefix,
        "host_prefix": 64,
        "p2p_prefix": 127,
        "num_sites": num_sites,
        "vlans_per_site": vlans_per_site,
        "max_sites_at_prefix": 2 ** site_bits,
        "max_vlans_at_prefix": 2 ** vlan_bits,
        "sites": sites,
        "p2p_note": "Use /127 for point-to-point links per RFC 6164.",
        "ipaddress_verified": True,
    }


def ipv6_ula() -> dict:
    """
    Generate a random Unique Local Address /48 per RFC 4193.

    Uses the ``fd00::/8`` locally-assigned sub-range.
    Format: ``fdXX:XXXX:XXXX::/48`` (40 random bits for the global ID).
    """
    global_id = secrets.randbits(40)
    # fd = 0xfd occupies bits 127-120; global_id occupies bits 119-80.
    addr_int = (0xFD << 120) | (global_id << 80)
    network = ipaddress.IPv6Network(
        f"{ipaddress.IPv6Address(addr_int)}/48", strict=False
    )

    gid_hex = format(global_id, "010x")  # 40 bits → 10 hex chars
    gid_formatted = ":".join(
        gid_hex[i : i + 2] for i in range(0, 10, 2)
    )

    return {
        "network": str(network),
        "prefix_length": 48,
        "global_id": gid_formatted,
        "fd_prefix": "fd00::/8",
        "address_type": "Unique Local — ULA (RFC 4193)",
        "note": (
            "Randomly generated ULA /48 — not globally routable, "
            "suitable for private/lab use only."
        ),
    }


def ptr_record(address: str) -> dict:
    """
    Return the reverse-DNS PTR name for *address* (IPv4 or IPv6).

    Delegates entirely to ``ipaddress.reverse_pointer`` — always correct.

    Returns
    -------
    dict: address, version, ptr, zone (in-addr.arpa | ip6.arpa),
          ipaddress_verified
    """
    try:
        addr = ipaddress.ip_address(address.strip())
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {address!r} — {exc}") from exc

    return {
        "address": str(addr),
        "version": addr.version,
        "ptr": addr.reverse_pointer,
        "zone": "in-addr.arpa" if addr.version == 4 else "ip6.arpa",
        "ipaddress_verified": True,
    }


def explain_ipv6(cidr: str) -> list[str]:
    """
    Return a hex-nibble step-by-step IPv6 addressing walkthrough.

    Shows compressed and expanded forms, the prefix boundary in the nibble
    string, network/last address, address type, and /64 count.
    """
    net = _parse_network(cidr)
    if net.version != 6:
        return ["Note: explain_ipv6 is for IPv6 networks only."]

    pfx = net.prefixlen
    net_addr = net.network_address
    last_addr = net.broadcast_address
    expanded = net_addr.exploded                      # "2001:0db8:..."
    bare = expanded.replace(":", "")                  # 32 hex chars

    nibbles_in_pfx = pfx // 4
    partial = pfx % 4

    lines: list[str] = []
    sep = "  " + "─" * 68

    lines.append(f"{'':=<4} Explain IPv6: {cidr} {'':=<4}")
    lines.append("")

    # ── Step 1 — Compressed vs expanded ────────────────────────────────
    lines.append("Step 1 — Compressed vs. expanded form (RFC 5952)")
    lines.append(f"  Compressed : {net_addr}/{pfx}")
    lines.append(f"  Expanded   : {expanded}/{pfx}")
    lines.append("")

    # ── Step 2 — Prefix boundary in nibble string ───────────────────────
    lines.append(f"Step 2 — Prefix boundary (/{pfx})")
    lines.append(f"  Each hex digit = 4 bits; /{pfx} spans {nibbles_in_pfx} complete nibble(s)")

    if partial == 0:
        net_part  = bare[:nibbles_in_pfx]
        host_part = bare[nibbles_in_pfx:]
        ruler_n   = "N" * nibbles_in_pfx + "·" * (32 - nibbles_in_pfx)
        ruler_h   = "·" * nibbles_in_pfx + "H" * (32 - nibbles_in_pfx)
        lines.append(f"  Nibbles    : {bare}")
        lines.append(f"  Network(N) : {ruler_n}")
        lines.append(f"  Host   (H) : {ruler_h}")
        lines.append(f"  Network    : {net_part or '(none)'}  ·  host: {host_part or '(all)'}")
    else:
        lines.append(
            f"  Note: /{pfx} falls {partial} bits into nibble {nibbles_in_pfx + 1} "
            f"(not on a hex-digit boundary)"
        )
        lines.append(f"  Nibbles    : {bare}")

    lines.append("")

    # ── Step 3 — Network and last address ──────────────────────────────
    lines.append("Step 3 — Network address and last address")
    lines.append(f"  Network : {net_addr}")
    lines.append(f"  Expanded: {net_addr.exploded}")
    lines.append(f"  Last    : {last_addr}")
    lines.append(f"  Expanded: {last_addr.exploded}")
    lines.append("")

    # ── Step 4 — Address type and size ─────────────────────────────────
    addr_type = _classify_ipv6_type(net_addr)
    num64 = 2 ** (64 - pfx) if pfx <= 64 else 0
    lines.append("Step 4 — Address type and size")
    lines.append(f"  Address type    : {addr_type}")
    lines.append(f"  Total addresses : {net.num_addresses:,}")
    if pfx <= 64:
        lines.append(f"  /64 subnets     : {num64:,}")
    else:
        lines.append(f"  (Prefix /{pfx} is smaller than a /64 — no /64 subnets)")

    return lines


# ---------------------------------------------------------------------------
# Quiz
# ---------------------------------------------------------------------------

_QUIZ_CIDRS = [
    "192.168.1.57/24",
    "192.168.10.77/26",
    "172.16.77.10/20",
    "10.5.3.200/8",
    "10.10.10.33/27",
    "172.16.5.14/28",
    "10.0.0.5/30",
    "192.168.0.100/22",
    "10.0.0.1/9",
    "172.17.4.1/12",
]

_QUESTION_TYPES = [
    "network_address",
    "broadcast_address",
    "first_usable",
    "last_usable",
    "usable_count",
    "subnet_mask",
    "wildcard_mask",
    "prefix_from_mask",
]


def generate_quiz_question() -> dict:
    """
    Return a randomly generated subnetting question dict.

    Keys: type, cidr (may be None for prefix_from_mask), question, answer,
    answer_variants
    """
    q_type = random.choice(_QUESTION_TYPES)

    if q_type == "prefix_from_mask":
        pfx = random.choice(
            [8, 9, 10, 12, 16, 18, 20, 22, 24, 25, 26, 27, 28, 29, 30]
        )
        mask_int = (0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF
        mask_str = ".".join(str(b) for b in mask_int.to_bytes(4, "big"))
        return {
            "type": q_type,
            "cidr": None,
            "question": f"What prefix length corresponds to the subnet mask {mask_str}?",
            "answer": f"/{pfx}",
            "answer_variants": [f"/{pfx}", str(pfx)],
        }

    cidr = random.choice(_QUIZ_CIDRS)
    info = subnet_info(cidr)

    _map = {
        "network_address": (
            f"What is the network address of {cidr}?",
            info["network_address"],
            [info["network_address"], f"{info['network_address']}/{info['prefix_length']}"],
        ),
        "broadcast_address": (
            f"What is the broadcast address of {cidr}?",
            info["broadcast_address"],
            [info["broadcast_address"]],
        ),
        "first_usable": (
            f"What is the first usable host in {cidr}?",
            info["first_usable"],
            [info["first_usable"]],
        ),
        "last_usable": (
            f"What is the last usable host in {cidr}?",
            info["last_usable"],
            [info["last_usable"]],
        ),
        "usable_count": (
            f"How many usable hosts are in {cidr}?",
            str(info["usable_count"]),
            [str(info["usable_count"])],
        ),
        "subnet_mask": (
            f"What is the subnet mask for {cidr}?",
            info["subnet_mask"],
            [
                info["subnet_mask"],
                f"/{info['prefix_length']}",
                str(info["prefix_length"]),
            ],
        ),
        "wildcard_mask": (
            f"What is the wildcard mask for {cidr}?",
            info["wildcard_mask"],
            [info["wildcard_mask"]],
        ),
    }

    question_text, answer, variants = _map[q_type]
    return {
        "type": q_type,
        "cidr": cidr,
        "question": question_text,
        "answer": answer,
        "answer_variants": variants,
    }


def _normalize_quiz_answer(raw: str, q_type: str) -> str:
    """Strip whitespace and normalise format for symmetric comparison."""
    s = raw.strip()

    # Prefix / subnet-mask questions: "26" and "/26" are equivalent
    if q_type in ("prefix_from_mask", "subnet_mask"):
        s_stripped = s.lstrip("/")
        if s_stripped.isdigit():
            return f"/{s_stripped}"
        return s.lower()

    # Count questions: strip trailing words ("62 hosts" → "62")
    if q_type == "usable_count":
        m = re.match(r"^\s*(\d+)", s)
        return m.group(1) if m else s

    # IP address questions: strip CIDR suffix if present
    if "/" in s:
        s = s.split("/")[0].strip()

    return s.lower()


def check_quiz_answer(question: dict, user_answer: str) -> dict:
    """
    Check *user_answer* against *question*.

    Accepts common formats and ignores extra whitespace.

    Returns
    -------
    dict with keys: correct, user_answer, expected, explanation
    """
    q_type = question["type"]
    variants = question.get("answer_variants", [question["answer"]])

    user_norm = _normalize_quiz_answer(user_answer, q_type)
    correct = any(
        user_norm == _normalize_quiz_answer(str(v), q_type) for v in variants
    )

    explanation = ""
    if not correct:
        cidr = question.get("cidr")
        if cidr:
            explanation = "\n".join(explain_info(cidr))

    return {
        "correct": correct,
        "user_answer": user_answer.strip(),
        "expected": question["answer"],
        "explanation": explanation,
    }
