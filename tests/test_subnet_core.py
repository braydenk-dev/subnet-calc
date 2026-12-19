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
