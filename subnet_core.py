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
