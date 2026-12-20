"""
tests/test_subnet_core.py
=========================
pytest suite for subnet_core.  Every core function is covered including
edge cases (/31 RFC 3021, /32, octet-boundary prefixes /8/16/24).

ipaddress-verified test cases at /9, /12, /20, /26, /8, /16, /24, /30, /31, /32.
"""

import ipaddress
import random

import pytest

import subnet_core as core


# ===========================================================================
# subnet_info — ipaddress-verified ground truth
# ===========================================================================


class TestSubnetInfo:

    @pytest.mark.parametrize(
        "cidr,exp_net,exp_bcast,exp_mask,exp_usable",
        [
            ("192.168.10.77/26",  "192.168.10.64",  "192.168.10.127", "255.255.255.192", 62),
            ("172.16.77.10/20",   "172.16.64.0",    "172.16.79.255",  "255.255.240.0",   4094),
            ("172.16.77.10/12",   "172.16.0.0",     "172.31.255.255", "255.240.0.0",     1048574),
            ("10.200.1.1/9",      "10.128.0.0",     "10.255.255.255", "255.128.0.0",     8388606),
            ("10.0.0.1/8",        "10.0.0.0",       "10.255.255.255", "255.0.0.0",       16777214),
            ("172.16.0.1/16",     "172.16.0.0",     "172.16.255.255", "255.255.0.0",     65534),
            ("192.168.1.100/24",  "192.168.1.0",    "192.168.1.255",  "255.255.255.0",   254),
            ("10.0.0.5/30",       "10.0.0.4",       "10.0.0.7",       "255.255.255.252", 2),
            ("10.0.0.1/31",       "10.0.0.0",       "10.0.0.1",       "255.255.255.254", 2),
            ("10.0.0.1/32",       "10.0.0.1",       "10.0.0.1",       "255.255.255.255", 1),
        ],
    )
    def test_known_values(self, cidr, exp_net, exp_bcast, exp_mask, exp_usable):
        info = core.subnet_info(cidr)
        assert info["network_address"] == exp_net,    f"{cidr}: network"
        assert info["broadcast_address"] == exp_bcast, f"{cidr}: broadcast"
        assert info["subnet_mask"] == exp_mask,        f"{cidr}: mask"
        assert info["usable_count"] == exp_usable,     f"{cidr}: usable"
        assert info["ipaddress_verified"] is True,     f"{cidr}: verified"

    def test_cross_check_matches_stdlib_for_all_cases(self):
        """Hand-computed values must match stdlib for every test CIDR."""
        cidrs = [
            "192.168.10.77/26", "172.16.77.10/20", "172.16.77.10/12",
            "10.200.1.1/9", "10.0.0.1/8", "172.16.0.1/16",
            "192.168.1.100/24", "10.0.0.5/30", "10.0.0.1/31", "10.0.0.1/32",
        ]
        for cidr in cidrs:
            info = core.subnet_info(cidr)
            net = ipaddress.ip_network(cidr, strict=False)
            assert info["network_address"] == str(net.network_address),  cidr
            assert info["broadcast_address"] == str(net.broadcast_address), cidr
            assert info["subnet_mask"] == str(net.netmask),               cidr

    def test_wildcard_mask_26(self):
        assert core.subnet_info("192.168.10.77/26")["wildcard_mask"] == "0.0.0.63"

    def test_wildcard_mask_20(self):
        assert core.subnet_info("172.16.77.10/20")["wildcard_mask"] == "0.0.15.255"

    @pytest.mark.parametrize("cidr,expected_block", [
        ("192.168.10.77/26",  64),
        ("172.16.77.10/20",   16),
        ("172.16.77.10/12",   16),
        ("10.200.1.1/9",     128),
        ("10.0.0.5/30",        4),
    ])
    def test_block_size(self, cidr, expected_block):
        assert core.subnet_info(cidr)["block_size"] == expected_block

    @pytest.mark.parametrize("cidr", ["10.0.0.1/8", "172.16.0.1/16", "192.168.1.100/24"])
    def test_block_size_on_octet_boundary_is_256(self, cidr):
        assert core.subnet_info(cidr)["block_size"] == 256, cidr

    def test_32_block_size_is_1(self):
        assert core.subnet_info("10.0.0.1/32")["block_size"] == 1

    def test_31_usable_is_2(self):
        info = core.subnet_info("10.0.0.1/31")
        assert info["usable_count"] == 2
        # RFC 3021: first_usable == network_address (no host-offset)
        assert info["first_usable"] == info["network_address"]

    def test_32_first_last_usable_equal_host(self):
        info = core.subnet_info("10.0.0.5/32")
        assert info["first_usable"] == "10.0.0.5"
        assert info["last_usable"] == "10.0.0.5"

    def test_address_class(self):
        assert core.subnet_info("10.0.0.1/8")["address_class"] == "A"
        assert core.subnet_info("172.16.0.1/16")["address_class"] == "B"
        assert core.subnet_info("192.168.1.100/24")["address_class"] == "C"

    def test_private_flag(self):
        assert core.subnet_info("192.168.1.0/24")["is_private"] is True
        assert core.subnet_info("8.8.8.0/24")["is_private"] is False

    def test_ipv6_returns_na_fields(self):
        info = core.subnet_info("2001:db8::/32")
        assert info["version"] == 6
        assert info["subnet_mask"] == "N/A"
        assert info["wildcard_mask"] == "N/A"
        assert info["block_size"] == "N/A"
        assert info["address_class"] == "N/A"

    def test_invalid_cidr_raises(self):
        with pytest.raises(ValueError):
            core.subnet_info("not.an.ip/24")
        with pytest.raises(ValueError):
            core.subnet_info("192.168.1.0/33")


# ===========================================================================
# explain_info — interesting-octet detection and AND-table alignment
# ===========================================================================


class TestExplainInfo:

    # ── helpers ─────────────────────────────────────────────────────────────

    def _step3_rows(self, lines: list[str]) -> list[str]:
        """Extract the three stripped binary rows from Step 3."""
        in_s3 = False
        rows: list[str] = []
        for line in lines:
            if "Step 3" in line:
                in_s3 = True
                continue
            if not in_s3:
                continue
            if "\u2190 IP" in line or "← IP" in line:
                rows.append(line.split("\u2190")[0].split("←")[0].strip())
            elif "\u2190 Mask" in line or "← Mask" in line:
                rows.append(line.split("\u2190")[0].split("←")[0].strip())
            elif ("\u2192" in line or "\u2013" in line) and len(rows) >= 2:
                rows.append(line.split("\u2192")[0].split("→")[0].strip())
                break
        return rows

    def _step2_text(self, lines: list[str]) -> str:
        in_s2 = False
        result: list[str] = []
        for line in lines:
            if "Step 2" in line:
                in_s2 = True
            if in_s2 and "Step 3" in line:
                break
            if in_s2:
                result.append(line)
        return "\n".join(result)

    # ── alignment: all three rows must be exactly 35 chars ──────────────────

    @pytest.mark.parametrize("cidr", [
        "192.168.10.77/26", "172.16.77.10/20", "172.16.77.10/12",
        "10.200.1.1/9", "10.0.0.1/8", "172.16.0.1/16",
        "192.168.1.100/24", "10.0.0.5/30", "10.0.0.1/31", "10.0.0.1/32",
    ])
    def test_step3_rows_exactly_35_chars(self, cidr):
        lines = core.explain_info(cidr)
        rows = self._step3_rows(lines)
        assert len(rows) == 3, f"{cidr}: expected 3 rows, got {len(rows)}"
        for row in rows:
            assert len(row) == 35, (
                f"{cidr}: row {row!r} is {len(row)} chars, expected 35"
            )

    @pytest.mark.parametrize("cidr", [
        "192.168.10.77/26", "172.16.77.10/20", "172.16.77.10/12",
        "10.200.1.1/9", "10.0.0.1/8", "172.16.0.1/16",
        "192.168.1.100/24", "10.0.0.5/30",
    ])
    def test_step3_dots_at_positions_8_17_26(self, cidr):
        lines = core.explain_info(cidr)
        rows = self._step3_rows(lines)
        for row in rows:
            assert row[8] == ".", f"{cidr}: expected '.' at pos 8 in {row!r}"
            assert row[17] == ".", f"{cidr}: expected '.' at pos 17 in {row!r}"
            assert row[26] == ".", f"{cidr}: expected '.' at pos 26 in {row!r}"

    # ── interesting-octet detection ──────────────────────────────────────────

    @pytest.mark.parametrize("cidr,octet_num", [
        ("10.200.1.1/9",      2),   # boundary in 2nd octet
        ("172.16.77.10/12",   2),   # boundary in 2nd octet
        ("172.16.77.10/20",   3),   # boundary in 3rd octet
        ("192.168.10.77/26",  4),   # boundary in 4th octet
    ])
    def test_interesting_octet_named_in_step2(self, cidr, octet_num):
        lines = core.explain_info(cidr)
        text = self._step2_text(lines)
        ordinals = {1: "1st", 2: "2nd", 3: "3rd", 4: "4th"}
        assert ordinals[octet_num] in text, (
            f"{cidr}: expected '{ordinals[octet_num]}' in Step 2:\n{text}"
        )

    @pytest.mark.parametrize("cidr", [
        "10.0.0.1/8", "172.16.0.1/16", "192.168.1.100/24",
    ])
    def test_on_boundary_prefix_mentions_256(self, cidr):
        full = "\n".join(core.explain_info(cidr))
        assert "256" in full, f"{cidr}: expected '256' in explain output"

    def test_32_mentions_single_host(self):
        full = "\n".join(core.explain_info("10.0.0.1/32"))
        assert "single" in full.lower() or "32" in full

    def test_31_mentions_rfc3021(self):
        full = "\n".join(core.explain_info("10.0.0.1/31"))
        assert "RFC 3021" in full or "point-to-point" in full.lower()

    def test_explain_network_address_matches_subnet_info(self):
        for cidr in ["192.168.10.77/26", "172.16.77.10/20", "10.200.1.1/9"]:
            info = core.subnet_info(cidr)
            full = "\n".join(core.explain_info(cidr))
            assert info["network_address"] in full, (
                f"{cidr}: network {info['network_address']} missing from explain"
            )

    def test_ipv6_returns_single_note_line(self):
        lines = core.explain_info("2001:db8::/32")
        assert len(lines) == 1
        assert "IPv4" in lines[0] or "only" in lines[0].lower()


# ===========================================================================
# vlsm_allocate
# ===========================================================================


class TestVLSM:

    def test_basic_fit(self):
        result = core.vlsm_allocate("10.0.0.0/24", [50, 25, 10, 2])
        assert result["fits"] is True
        assert len(result["subnets"]) == 4
        for s in result["subnets"]:
            assert s["fits"] is True

    def test_largest_first_allocation_prefix(self):
        """50-host request must get /26 regardless of input order."""
        result = core.vlsm_allocate("10.0.0.0/24", [2, 10, 50, 25])
        subnet_50 = result["subnets"][2]  # original index 2
        assert subnet_50["prefix"] == 26
        assert subnet_50["usable_count"] == 62

    def test_no_overlap(self):
        result = core.vlsm_allocate("10.0.0.0/24", [50, 25, 10, 2])
        nets = [
            ipaddress.ip_network(f"{s['network']}/{s['prefix']}")
            for s in result["subnets"]
            if s["fits"]
        ]
        for i, n1 in enumerate(nets):
            for n2 in nets[i + 1:]:
                assert not n1.overlaps(n2), f"{n1} overlaps {n2}"

    def test_all_inside_base(self):
        base = ipaddress.ip_network("10.0.0.0/24")
        result = core.vlsm_allocate("10.0.0.0/24", [50, 25, 10, 2])
        for s in result["subnets"]:
            if s["fits"]:
                sub = ipaddress.ip_network(f"{s['network']}/{s['prefix']}")
                assert base.supernet_of(sub) or base == sub

    def test_overflow_detected(self):
        result = core.vlsm_allocate("10.0.0.0/29", [100, 100])
        assert result["fits"] is False
        assert any(s["fits"] is False for s in result["subnets"])

    def test_single_host_gives_32(self):
        result = core.vlsm_allocate("10.0.0.0/30", [1])
        assert result["subnets"][0]["prefix"] == 32

    def test_two_hosts_gives_31(self):
        result = core.vlsm_allocate("10.0.0.0/24", [2])
        assert result["subnets"][0]["prefix"] == 31

    def test_original_order_preserved(self):
        counts = [10, 50, 2, 25]
        result = core.vlsm_allocate("10.0.0.0/24", counts)
        for i, s in enumerate(result["subnets"]):
            assert s["requested_hosts"] == counts[i]

    def test_invalid_host_count_raises(self):
        with pytest.raises(ValueError):
            core.vlsm_allocate("10.0.0.0/24", [0])
        with pytest.raises(ValueError):
            core.vlsm_allocate("10.0.0.0/24", [-1])

    def test_empty_host_counts_raises(self):
        with pytest.raises(ValueError):
            core.vlsm_allocate("10.0.0.0/24", [])


# ===========================================================================
# split_network
# ===========================================================================


class TestSplitNetwork:

    def test_split_into_4(self):
        subnets = core.split_network("10.0.0.0/24", into=4)
        assert len(subnets) == 4
        assert subnets[0] == "10.0.0.0/26"
        assert subnets[-1] == "10.0.0.192/26"

    def test_split_into_8(self):
        subnets = core.split_network("172.16.0.0/16", into=8)
        assert len(subnets) == 8

    def test_split_by_prefix(self):
        subnets = core.split_network("172.16.0.0/16", prefix=20)
        assert len(subnets) == 16
        assert all("/20" in s for s in subnets)

    def test_into_not_power_of_2_raises(self):
        with pytest.raises(ValueError, match="power of 2"):
            core.split_network("10.0.0.0/24", into=3)

    def test_prefix_smaller_than_current_raises(self):
        with pytest.raises(ValueError):
            core.split_network("10.0.0.0/24", prefix=16)

    def test_neither_arg_raises(self):
        with pytest.raises(ValueError):
            core.split_network("10.0.0.0/24")

    def test_both_args_raises(self):
        with pytest.raises(ValueError):
            core.split_network("10.0.0.0/24", into=4, prefix=26)

    def test_into_1_returns_original(self):
        result = core.split_network("10.0.0.0/24", into=1)
        assert result == ["10.0.0.0/24"]

    def test_subnets_cover_full_range(self):
        subnets = core.split_network("192.168.0.0/22", into=4)
        nets = [ipaddress.ip_network(s) for s in subnets]
        total = sum(n.num_addresses for n in nets)
        assert total == ipaddress.ip_network("192.168.0.0/22").num_addresses


# ===========================================================================
# summarize_networks
# ===========================================================================


class TestSummarize:

    def test_exact_fit_two_24s(self):
        result = core.summarize_networks(["192.168.0.0/24", "192.168.1.0/24"])
        assert result["summary"] == "192.168.0.0/23"
        assert result["covers_extra"] is False
        assert result["extra_addresses"] == 0

    def test_extra_space_detected(self):
        # 3 of 4 possible /24s — summary /22 covers the 4th
        result = core.summarize_networks(
            ["192.168.0.0/24", "192.168.1.0/24", "192.168.2.0/24"]
        )
        assert result["summary"] == "192.168.0.0/22"
        assert result["covers_extra"] is True
        assert result["extra_addresses"] == 256  # one missing /24

    def test_single_network(self):
        result = core.summarize_networks(["10.0.0.0/8"])
        assert result["summary"] == "10.0.0.0/8"
        assert result["covers_extra"] is False

    def test_four_exact_26s(self):
        result = core.summarize_networks(
            ["10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26", "10.0.0.192/26"]
        )
        assert result["summary"] == "10.0.0.0/24"
        assert result["covers_extra"] is False

    def test_empty_raises(self):
        with pytest.raises(ValueError):
            core.summarize_networks([])

    def test_mixed_version_raises(self):
        with pytest.raises(ValueError):
            core.summarize_networks(["10.0.0.0/24", "2001:db8::/32"])


# ===========================================================================
# check_networks
# ===========================================================================


class TestCheckNetworks:

    def test_equal(self):
        r = core.check_networks("10.0.0.0/24", "10.0.0.0/24")
        assert r["relation"] == "equal"

    def test_contains(self):
        r = core.check_networks("10.0.0.0/24", "10.0.0.128/25")
        assert r["relation"] == "contains"

    def test_contained_by(self):
        r = core.check_networks("10.0.0.128/25", "10.0.0.0/24")
        assert r["relation"] == "contained_by"

    def test_disjoint_non_adjacent(self):
        r = core.check_networks("10.0.0.0/24", "10.0.2.0/24")
        assert r["relation"] == "disjoint"
        assert "adjacent" not in r["detail"].lower()

    def test_disjoint_adjacent(self):
        r = core.check_networks("10.0.0.0/25", "10.0.0.128/25")
        assert r["relation"] == "disjoint"
        assert "adjacent" in r["detail"].lower()

    def test_mixed_version_raises(self):
        with pytest.raises(ValueError):
            core.check_networks("10.0.0.0/24", "2001:db8::/32")


# ===========================================================================
# check_quiz_answer — format tolerance (Change #5)
# ===========================================================================


class TestQuizAnswerNormalization:

    def _q(self, q_type: str, answer: str, variants: list[str] | None = None) -> dict:
        return {
            "type": q_type,
            "cidr": "192.168.10.77/26",
            "question": "test",
            "answer": answer,
            "answer_variants": variants or [answer],
        }

    # IP address tolerances
    def test_ip_trailing_space(self):
        q = self._q("network_address", "192.168.10.64")
        assert core.check_quiz_answer(q, "192.168.10.64 ")["correct"] is True

    def test_ip_leading_space(self):
        q = self._q("network_address", "192.168.10.64")
        assert core.check_quiz_answer(q, "  192.168.10.64")["correct"] is True

    def test_ip_with_cidr_suffix_stripped(self):
        q = self._q("network_address", "192.168.10.64")
        assert core.check_quiz_answer(q, "192.168.10.64/26")["correct"] is True

    # Prefix tolerances
    def test_prefix_with_slash(self):
        q = self._q("prefix_from_mask", "/26", variants=["/26", "26"])
        assert core.check_quiz_answer(q, "/26")["correct"] is True

    def test_prefix_without_slash(self):
        q = self._q("prefix_from_mask", "/26", variants=["/26", "26"])
        assert core.check_quiz_answer(q, "26")["correct"] is True

    def test_prefix_with_surrounding_spaces(self):
        q = self._q("prefix_from_mask", "/26", variants=["/26", "26"])
        assert core.check_quiz_answer(q, " /26 ")["correct"] is True

    # Subnet mask tolerances
    def test_subnet_mask_dotted_decimal(self):
        q = self._q("subnet_mask", "255.255.255.192",
                    variants=["255.255.255.192", "/26", "26"])
        assert core.check_quiz_answer(q, "255.255.255.192")["correct"] is True

    def test_subnet_mask_as_prefix_with_slash(self):
        q = self._q("subnet_mask", "255.255.255.192",
                    variants=["255.255.255.192", "/26", "26"])
        assert core.check_quiz_answer(q, "/26")["correct"] is True

    def test_subnet_mask_as_prefix_without_slash(self):
        q = self._q("subnet_mask", "255.255.255.192",
                    variants=["255.255.255.192", "/26", "26"])
        assert core.check_quiz_answer(q, "26")["correct"] is True

    # Count tolerances
    def test_count_plain_number(self):
        q = self._q("usable_count", "62")
        assert core.check_quiz_answer(q, "62")["correct"] is True

    def test_count_with_word_suffix(self):
        q = self._q("usable_count", "62")
        assert core.check_quiz_answer(q, "62 hosts")["correct"] is True

    def test_count_with_surrounding_spaces(self):
        q = self._q("usable_count", "62")
        assert core.check_quiz_answer(q, "  62  ")["correct"] is True

    # Wrong answer behaviour
    def test_wrong_answer_is_false(self):
        q = self._q("network_address", "192.168.10.64")
        r = core.check_quiz_answer(q, "192.168.10.0")
        assert r["correct"] is False
        assert r["expected"] == "192.168.10.64"

    def test_wrong_answer_includes_explanation(self):
        q = self._q("network_address", "192.168.10.64")
        r = core.check_quiz_answer(q, "192.168.10.0")
        assert len(r["explanation"]) > 0

    # Round-trip: generated question always passes its own answer
    def test_generated_question_passes_own_answer(self):
        random.seed(42)
        for _ in range(30):
            q = core.generate_quiz_question()
            r = core.check_quiz_answer(q, q["answer"])
            assert r["correct"] is True, (
                f"Q: {q['question']}\n"
                f"Expected: {q['answer']!r}\n"
                f"Variants: {q['answer_variants']}"
            )


# ===========================================================================
# IPv4 special-range classification — RFC 6890 / IANA
# ===========================================================================


class TestIPv4SpecialRanges:

    @pytest.mark.parametrize("address,fragment", [
        ("127.0.0.1",         "Loopback"),
        ("127.255.255.255",   "Loopback"),
        ("169.254.1.1",       "Link-Local"),
        ("169.254.254.254",   "Link-Local"),
        ("100.64.0.1",        "CGNAT"),
        ("100.127.255.255",   "CGNAT"),
        ("10.0.0.1",          "Private"),
        ("10.255.255.255",    "Private"),
        ("172.16.0.1",        "Private"),
        ("172.31.255.255",    "Private"),
        ("192.168.0.1",       "Private"),
        ("192.168.255.255",   "Private"),
        ("192.0.2.1",         "Documentation"),
        ("198.51.100.1",      "Documentation"),
        ("203.0.113.1",       "Documentation"),
        ("224.0.0.1",         "Multicast"),
        ("239.255.255.255",   "Multicast"),
        ("240.0.0.1",         "Reserved"),
        ("255.255.255.255",   "Broadcast"),
        ("8.8.8.8",           "Public"),
        ("1.1.1.1",           "Public"),
    ])
    def test_special_range_label(self, address: str, fragment: str) -> None:
        info = core.subnet_info(f"{address}/32")
        assert fragment.lower() in info["special_range"].lower(), (
            f"{address}: expected {fragment!r} in {info['special_range']!r}"
        )

    def test_special_range_key_present_for_all_ipv4(self) -> None:
        assert "special_range" in core.subnet_info("10.0.0.0/8")

    def test_special_range_na_for_ipv6(self) -> None:
        info = core.subnet_info("2001:db8::/32")
        assert info["special_range"] == "N/A"


# ===========================================================================
# ipv6_info
# ===========================================================================


class TestIPv6Info:

    def test_global_unicast_fields(self) -> None:
        r = core.ipv6_info("2001:db8:abcd:12::/64")
        assert r["prefix_length"] == 64
        assert r["network_address"] == "2001:db8:abcd:12::"
        assert r["total_addresses"] == 2 ** 64
        assert r["num_slash64s"] == 1
        assert r["ipaddress_verified"] is True

    def test_documentation_type(self) -> None:
        r = core.ipv6_info("2001:db8::/32")
        assert "documentation" in r["address_type"].lower()

    def test_link_local_type(self) -> None:
        assert "link-local" in core.ipv6_info("fe80::/10")["address_type"].lower()

    def test_ula_type(self) -> None:
        t = core.ipv6_info("fd12:3456:789a::/48")["address_type"].lower()
        assert "unique local" in t or "ula" in t

    def test_multicast_type(self) -> None:
        assert "multicast" in core.ipv6_info("ff02::/16")["address_type"].lower()

    def test_loopback_type(self) -> None:
        assert "loopback" in core.ipv6_info("::1/128")["address_type"].lower()

    def test_unspecified_type(self) -> None:
        assert "unspecified" in core.ipv6_info("::/128")["address_type"].lower()

    def test_ipv4_mapped_type(self) -> None:
        assert "ipv4" in core.ipv6_info("::ffff:0:0/96")["address_type"].lower()

    def test_expanded_form_length(self) -> None:
        r = core.ipv6_info("2001:db8::/32")
        assert len(r["network_address_expanded"]) == 39   # 32 hex + 7 colons

    def test_slash48_gives_65536_slash64s(self) -> None:
        assert core.ipv6_info("2001:db8::/48")["num_slash64s"] == 65536

    def test_slash128_gives_zero_slash64s(self) -> None:
        assert core.ipv6_info("::1/128")["num_slash64s"] == 0

    def test_total_matches_stdlib(self) -> None:
        import ipaddress as _ip
        assert (
            core.ipv6_info("2001:db8::/32")["total_addresses"]
            == _ip.ip_network("2001:db8::/32").num_addresses
        )

    def test_raises_on_ipv4(self) -> None:
        with pytest.raises(ValueError):
            core.ipv6_info("10.0.0.0/8")


# ===========================================================================
# ipv6_eui64
# ===========================================================================


class TestIPv6EUI64:

    def test_known_mac_eui64_bytes(self) -> None:
        r = core.ipv6_eui64("2001:db8:1:1::/64", "00:1A:2B:3C:4D:5E")
        assert r["eui64_bytes"] == "02:1a:2b:ff:fe:3c:4d:5e"

    def test_known_mac_interface_id(self) -> None:
        r = core.ipv6_eui64("2001:db8:1:1::/64", "00:1A:2B:3C:4D:5E")
        assert r["interface_id"] == "021a:2bff:fe3c:4d5e"

    def test_address_inside_network(self) -> None:
        import ipaddress as _ip
        r = core.ipv6_eui64("2001:db8:1:1::/64", "00:1A:2B:3C:4D:5E")
        assert _ip.IPv6Address(r["address"]) in _ip.IPv6Network("2001:db8:1:1::/64")

    def test_dash_separator_accepted(self) -> None:
        r1 = core.ipv6_eui64("2001:db8::/64", "00:1A:2B:3C:4D:5E")
        r2 = core.ipv6_eui64("2001:db8::/64", "00-1A-2B-3C-4D-5E")
        assert r1["address"] == r2["address"]

    def test_no_separator_accepted(self) -> None:
        r1 = core.ipv6_eui64("2001:db8::/64", "00:1A:2B:3C:4D:5E")
        r2 = core.ipv6_eui64("2001:db8::/64", "001A2B3C4D5E")
        assert r1["address"] == r2["address"]

    def test_ul_bit_flip_zero_to_two(self) -> None:
        r = core.ipv6_eui64("2001:db8::/64", "00:00:00:00:00:00")
        assert r["eui64_bytes"].startswith("02:")

    def test_ul_bit_flip_two_to_zero(self) -> None:
        r = core.ipv6_eui64("2001:db8::/64", "02:00:00:00:00:00")
        assert r["eui64_bytes"].startswith("00:")

    def test_fffe_inserted(self) -> None:
        r = core.ipv6_eui64("2001:db8::/64", "00:1A:2B:3C:4D:5E")
        assert "ff:fe" in r["eui64_bytes"]

    def test_steps_non_empty(self) -> None:
        r = core.ipv6_eui64("2001:db8::/64", "00:1A:2B:3C:4D:5E")
        assert len(r["steps"]) > 0

    def test_non_64_raises(self) -> None:
        with pytest.raises(ValueError, match="/64"):
            core.ipv6_eui64("2001:db8::/48", "00:1A:2B:3C:4D:5E")

    def test_invalid_mac_raises(self) -> None:
        with pytest.raises(ValueError):
            core.ipv6_eui64("2001:db8::/64", "not-a-mac")

    def test_verified_flag(self) -> None:
        assert core.ipv6_eui64("2001:db8::/64", "00:1A:2B:3C:4D:5E")["ipaddress_verified"] is True


# ===========================================================================
# ipv6_split
# ===========================================================================


class TestIPv6Split:

    def test_slash48_to_slash64_total(self) -> None:
        assert core.ipv6_split("2001:db8:abcd::/48", 64)["total_subnets"] == 65536

    def test_default_shows_10(self) -> None:
        r = core.ipv6_split("2001:db8::/32", 64)
        assert r["shown"] == 10
        assert len(r["subnets"]) == 10

    def test_show_n_respected(self) -> None:
        r = core.ipv6_split("2001:db8::/32", 64, show_n=5)
        assert r["shown"] == 5
        assert len(r["subnets"]) == 5

    def test_first_subnet_is_base(self) -> None:
        r = core.ipv6_split("2001:db8::/48", 64)
        assert r["subnets"][0] == "2001:db8::/64"

    def test_subnets_are_valid_cidr(self) -> None:
        import ipaddress as _ip
        for s in core.ipv6_split("2001:db8::/48", 64)["subnets"]:
            _ip.IPv6Network(s)  # must not raise

    def test_small_network_shows_all(self) -> None:
        # /126 → /128: exactly 4 subnets
        r = core.ipv6_split("2001:db8::/126", 128, show_n=100)
        assert r["total_subnets"] == 4
        assert r["shown"] == 4

    def test_prefix_not_larger_raises(self) -> None:
        with pytest.raises(ValueError):
            core.ipv6_split("2001:db8::/64", 48)

    def test_equal_prefix_raises(self) -> None:
        with pytest.raises(ValueError):
            core.ipv6_split("2001:db8::/64", 64)

    def test_note_absent_when_all_shown(self) -> None:
        r = core.ipv6_split("2001:db8::/126", 128, show_n=100)
        assert r["note"] is None

    def test_note_present_when_truncated(self) -> None:
        r = core.ipv6_split("2001:db8::/32", 64, show_n=5)
        assert r["note"] is not None


# ===========================================================================
# ipv6_plan
# ===========================================================================


class TestIPv6Plan:

    def test_basic_structure(self) -> None:
        r = core.ipv6_plan("2001:db8:abcd::/48", 4, 20)
        assert len(r["sites"]) == 4
        assert all(len(s["vlans"]) == 20 for s in r["sites"])

    def test_site_prefix_nibble_aligned(self) -> None:
        assert core.ipv6_plan("2001:db8::/48", 4, 4)["site_prefix"] % 4 == 0

    def test_vlan_prefix_nibble_aligned(self) -> None:
        assert core.ipv6_plan("2001:db8::/48", 4, 20)["vlan_prefix"] % 4 == 0

    def test_host_prefix_is_64(self) -> None:
        assert core.ipv6_plan("2001:db8::/48", 4, 20)["host_prefix"] == 64

    def test_p2p_prefix_is_127(self) -> None:
        assert core.ipv6_plan("2001:db8::/48", 4, 20)["p2p_prefix"] == 127

    def test_site_networks_valid(self) -> None:
        import ipaddress as _ip
        r = core.ipv6_plan("2001:db8::/48", 4, 20)
        for s in r["sites"]:
            net = _ip.IPv6Network(s["network"])
            assert net.prefixlen == r["site_prefix"]

    def test_vlans_contained_in_site(self) -> None:
        import ipaddress as _ip
        r = core.ipv6_plan("2001:db8::/48", 2, 4)
        for site in r["sites"]:
            site_net = _ip.IPv6Network(site["network"])
            for vlan in site["vlans"]:
                assert _ip.IPv6Network(vlan["network"]).subnet_of(site_net)

    def test_sites_no_overlap(self) -> None:
        import ipaddress as _ip
        r = core.ipv6_plan("2001:db8::/48", 4, 4)
        nets = [_ip.IPv6Network(s["network"]) for s in r["sites"]]
        for i in range(len(nets)):
            for j in range(i + 1, len(nets)):
                assert not nets[i].overlaps(nets[j])

    def test_verified_flag(self) -> None:
        assert core.ipv6_plan("2001:db8::/48", 2, 2)["ipaddress_verified"] is True

    def test_overflow_raises(self) -> None:
        # Trying to fit too many sites+vlans within a /60 (only 4 bits left)
        with pytest.raises(ValueError):
            core.ipv6_plan("2001:db8::/60", 4, 4)


# ===========================================================================
# ipv6_ula
# ===========================================================================


class TestIPv6ULA:

    def test_starts_with_fd(self) -> None:
        import ipaddress as _ip
        r = core.ipv6_ula()
        addr = _ip.IPv6Address(r["network"].split("/")[0])
        assert int(addr) >> 120 == 0xFD

    def test_prefix_is_48(self) -> None:
        r = core.ipv6_ula()
        assert r["prefix_length"] == 48
        assert "/48" in r["network"]

    def test_in_ula_range(self) -> None:
        import ipaddress as _ip
        r = core.ipv6_ula()
        net = _ip.IPv6Network(r["network"])
        assert net.subnet_of(_ip.IPv6Network("fc00::/7"))

    def test_randomness(self) -> None:
        # Probability of collision is 1 / 2^40 — negligible
        assert core.ipv6_ula()["network"] != core.ipv6_ula()["network"]

    def test_global_id_formatted(self) -> None:
        r = core.ipv6_ula()
        # "xx:xx:xx:xx:xx" — 5 colon-separated byte pairs
        parts = r["global_id"].split(":")
        assert len(parts) == 5
        assert all(len(p) == 2 for p in parts)


# ===========================================================================
# ptr_record
# ===========================================================================


class TestPTRRecord:

    def test_ipv4_known(self) -> None:
        assert core.ptr_record("192.0.2.1")["ptr"] == "1.2.0.192.in-addr.arpa"

    def test_ipv4_loopback(self) -> None:
        assert core.ptr_record("127.0.0.1")["ptr"] == "1.0.0.127.in-addr.arpa"

    def test_ipv6_loopback(self) -> None:
        expected = (
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0"
            ".0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"
        )
        assert core.ptr_record("::1")["ptr"] == expected

    def test_ipv4_zone(self) -> None:
        assert core.ptr_record("1.2.3.4")["zone"] == "in-addr.arpa"

    def test_ipv6_zone(self) -> None:
        assert core.ptr_record("2001:db8::1")["zone"] == "ip6.arpa"

    def test_ipv4_matches_stdlib(self) -> None:
        import ipaddress as _ip
        addr = "198.51.100.42"
        assert core.ptr_record(addr)["ptr"] == _ip.IPv4Address(addr).reverse_pointer

    def test_ipv6_matches_stdlib(self) -> None:
        import ipaddress as _ip
        addr = "2001:db8:abcd:12::1"
        assert core.ptr_record(addr)["ptr"] == _ip.IPv6Address(addr).reverse_pointer

    def test_invalid_raises(self) -> None:
        with pytest.raises(ValueError):
            core.ptr_record("not-an-ip")

    def test_verified_flag(self) -> None:
        assert core.ptr_record("8.8.8.8")["ipaddress_verified"] is True


# ===========================================================================
# explain_ipv6
# ===========================================================================


class TestExplainIPv6:

    def test_returns_list_of_strings(self) -> None:
        lines = core.explain_ipv6("2001:db8::/32")
        assert isinstance(lines, list)
        assert all(isinstance(l, str) for l in lines)

    def test_contains_expanded_form(self) -> None:
        joined = "\n".join(core.explain_ipv6("2001:db8::/32"))
        assert "2001:0db8:" in joined

    def test_contains_prefix_length(self) -> None:
        assert "/32" in "\n".join(core.explain_ipv6("2001:db8::/32"))

    def test_contains_last_address(self) -> None:
        import ipaddress as _ip
        last = str(_ip.ip_network("2001:db8::/32").broadcast_address)
        assert last in "\n".join(core.explain_ipv6("2001:db8::/32"))

    def test_ipv4_input_returns_note(self) -> None:
        lines = core.explain_ipv6("192.168.1.0/24")
        assert len(lines) == 1
        assert "ipv6" in lines[0].lower()

    def test_non_nibble_prefix_handled(self) -> None:
        # /33 is not on a nibble boundary — should not raise
        lines = core.explain_ipv6("2001:db8::/33")
        assert len(lines) > 1
