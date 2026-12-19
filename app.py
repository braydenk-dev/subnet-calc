"""
app.py — Streamlit web UI for the subnet-tool.

All subnetting logic lives in subnet_core.py — zero math here.

Tabs
----
1. Info          — full subnet breakdown + binary walkthrough
2. VLSM          — variable-length subnet allocation
3. Split         — equal-split a network
4. Summarize     — find the best summary route
5. Check Overlap — relationship between two networks
6. Quiz          — CCNA-style flash-card quiz
"""

import streamlit as st

from subnet_core import (
    check_networks,
    check_quiz_answer,
    explain_info,
    generate_quiz_question,
    split_network,
    subnet_info,
    summarize_networks,
    vlsm_allocate,
)

# ── Page config ────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Subnet Tool",
    page_icon="🌐",
    layout="centered",  # narrow = mobile-friendly by default
)

st.title("🌐 Subnet Tool")
st.caption("CCNA-ready subnetting — CLI + Web  ·  all maths in `subnet_core.py`")

TABS = ["Info", "VLSM", "Split", "Summarize", "Check Overlap", "Quiz"]
tabs = st.tabs(TABS)


# ── Shared helpers ─────────────────────────────────────────────────────────────

def _field(label: str, value: str) -> None:
    """Single labelled value — stacks cleanly on narrow screens."""
    st.markdown(
        f"<p style='margin:0 0 2px;color:#888;font-size:.78rem'>{label}</p>"
        f"<code style='font-size:.95rem'>{value}</code>",
        unsafe_allow_html=True,
    )
    st.write("")  # small spacer


def _explain_block(cidr: str, label: str = "") -> None:
    """Render binary walkthrough inside an expander (IPv4 only)."""
    heading = f"Binary walkthrough — {label or cidr}"
    with st.expander(heading, expanded=False):
        try:
            lines = explain_info(cidr)
            st.code("\n".join(lines), language=None)
        except ValueError as exc:
            st.warning(str(exc))


def _relation_icon(rel: str) -> str:
    return {"equal": "🟢", "contains": "🔵", "contained_by": "🔵",
            "overlap": "🟡", "disjoint": "⚫"}.get(rel, "⚪")


# ══════════════════════════════════════════════════════════════════════════════
# Tab 1 — Info
# ══════════════════════════════════════════════════════════════════════════════
with tabs[0]:
    st.subheader("Subnet Info")

    cidr = st.text_input(
        "CIDR block (IPv4 or IPv6)",
        value="192.168.10.77/26",
        placeholder="e.g. 10.0.0.0/8",
        key="info_cidr",
    )
    explain_on = st.checkbox("Show binary walkthrough (IPv4)", key="info_explain")

    if st.button("Calculate", key="info_btn", use_container_width=True):
        cidr = cidr.strip()
        if not cidr:
            st.warning("Enter a CIDR block.")
        else:
            try:
                info = subnet_info(cidr)
                v = info["version"]
                st.success(f"IPv{v} · `{cidr}`")

                # Two-column grid — collapses gracefully on mobile
                c1, c2 = st.columns(2)
                with c1:
                    _field("Network address", info["network_address"])
                    _field("First usable", info["first_usable"])
                    _field("Usable hosts", f"{info['usable_count']:,}")
                    if v == 4:
                        _field("Subnet mask", info["subnet_mask"])
                        _field("Address class", info["address_class"])
                with c2:
                    _field("Broadcast", info["broadcast_address"])
                    _field("Last usable", info["last_usable"])
                    _field("Total addresses", f"{info['total_addresses']:,}")
                    if v == 4:
                        _field("Wildcard mask", info["wildcard_mask"])
                        _field("Block size", str(info["block_size"]))

                # Metrics row
                m1, m2, m3 = st.columns(3)
                m1.metric("Prefix", f"/{info['prefix_length']}")
                m2.metric("Private", "Yes" if info["is_private"] else "No")
                m3.metric("Verified", "✅" if info["ipaddress_verified"] else "❌")

                if explain_on:
                    _explain_block(cidr)

            except ValueError as exc:
                st.error(str(exc))


# ══════════════════════════════════════════════════════════════════════════════
# Tab 2 — VLSM
# ══════════════════════════════════════════════════════════════════════════════
with tabs[1]:
    st.subheader("VLSM Allocation")
    st.caption("Subnets are allocated largest-first to minimise wasted space.")

    base_net = st.text_input("Parent network", value="192.168.1.0/24", key="vlsm_base")
    hosts_raw = st.text_input(
        "Required hosts per subnet (comma-separated)",
        value="50, 20, 10, 2",
        key="vlsm_hosts",
    )
    vlsm_explain = st.checkbox("Show binary walkthrough for each subnet (IPv4)", key="vlsm_explain")

    if st.button("Allocate", key="vlsm_btn", use_container_width=True):
        try:
            counts = [int(x.strip()) for x in hosts_raw.split(",") if x.strip()]
            if not counts:
                st.warning("Enter at least one host count.")
            else:
                result = vlsm_allocate(base_net, counts)
                if result["fits"]:
                    st.success(f"All {len(counts)} subnets fit in `{result['base']}`")
                else:
                    st.error("⚠ Not all subnets fit — some overflowed the parent.")

                rows = [
                    {
                        "#": i + 1,
                        "Hosts req.": s["requested_hosts"],
                        "Network": s["network"],
                        "Mask": f"/{s['prefix']}",
                        "First usable": s["first_usable"],
                        "Last usable": s["last_usable"],
                        "Usable": s["usable_count"],
                        "Fits": "✅" if s["fits"] else "❌",
                    }
                    for i, s in enumerate(result["subnets"])
                ]
                st.dataframe(rows, use_container_width=True, hide_index=True)

                if vlsm_explain:
                    for i, s in enumerate(result["subnets"], 1):
                        if s["network"] not in ("OVERFLOW",):
                            _explain_block(
                                f"{s['network']}/{s['prefix']}",
                                label=f"Subnet {i} — {s['network']}/{s['prefix']}",
                            )

        except ValueError as exc:
            st.error(str(exc))


# ══════════════════════════════════════════════════════════════════════════════
# Tab 3 — Split
# ══════════════════════════════════════════════════════════════════════════════
with tabs[2]:
    st.subheader("Split Network")

    split_net = st.text_input("Network to split", value="10.0.0.0/24", key="split_net")
    mode = st.radio("Split by", ["Number of subnets", "New prefix length"], horizontal=True)

    if mode == "Number of subnets":
        n_sub = st.number_input("Count (power of 2)", min_value=2, max_value=1024, value=4, step=1)
        split_kwargs: dict = {"into": int(n_sub)}
    else:
        new_pfx = st.number_input("New prefix length", min_value=1, max_value=128, value=26, step=1)
        split_kwargs = {"prefix": int(new_pfx)}

    split_explain = st.checkbox("Show binary walkthrough for parent network", key="split_explain")

    if st.button("Split", key="split_btn", use_container_width=True):
        try:
            subnets = split_network(split_net, **split_kwargs)
            st.success(f"{len(subnets):,} subnets")
            st.dataframe(
                [{"#": i + 1, "Subnet CIDR": s} for i, s in enumerate(subnets)],
                use_container_width=True,
                hide_index=True,
            )
            if split_explain:
                _explain_block(split_net.strip(), label=f"Parent — {split_net.strip()}")
        except ValueError as exc:
            st.error(str(exc))


# ══════════════════════════════════════════════════════════════════════════════
# Tab 4 — Summarize
# ══════════════════════════════════════════════════════════════════════════════
with tabs[3]:
    st.subheader("Summarize Networks")
    st.caption("Finds the most specific summary route that covers all inputs.")

    nets_raw = st.text_area(
        "Networks — one per line or comma-separated",
        value="192.168.0.0/24\n192.168.1.0/24\n192.168.2.0/24\n192.168.3.0/24",
        height=130,
        key="sum_nets",
    )
    sum_explain = st.checkbox("Show binary walkthrough for summary route", key="sum_explain")

    if st.button("Summarize", key="sum_btn", use_container_width=True):
        try:
            raw_list = [n.strip() for n in nets_raw.replace(",", "\n").splitlines() if n.strip()]
            result = summarize_networks(raw_list)

            st.success(f"Summary route: **`{result['summary']}`**")

            m1, m2 = st.columns(2)
            m1.metric("Input networks", len(result["input_networks"]))
            m2.metric(
                "Extra addresses",
                f"{result['extra_addresses']:,}" if result["covers_extra"] else "0",
            )
            if result["covers_extra"]:
                st.info(
                    f"The summary covers {result['extra_addresses']:,} extra addresses "
                    "not in your list — supernet overshoot is normal."
                )

            st.dataframe(
                [{"Normalised input": n} for n in result["input_networks"]],
                use_container_width=True,
                hide_index=True,
            )

            if sum_explain:
                _explain_block(result["summary"], label=f"Summary — {result['summary']}")

        except ValueError as exc:
            st.error(str(exc))


# ══════════════════════════════════════════════════════════════════════════════
# Tab 5 — Check Overlap
# ══════════════════════════════════════════════════════════════════════════════
with tabs[4]:
    st.subheader("Check Overlap")
    st.caption("Shows the relationship between two networks.")

    # Stack inputs vertically for narrow screens
    net1 = st.text_input("Network A", value="10.0.0.0/8",    key="chk_net1")
    net2 = st.text_input("Network B", value="10.1.2.0/24",   key="chk_net2")
    chk_explain = st.checkbox("Show binary walkthrough for both networks (IPv4)", key="chk_explain")

    if st.button("Check", key="chk_btn", use_container_width=True):
        try:
            result = check_networks(net1, net2)
            icon = _relation_icon(result["relation"])
            st.markdown(f"### {icon} `{result['relation'].upper()}`")
            st.info(result["detail"])

            if chk_explain:
                _explain_block(net1.strip(), label=f"Network A — {net1.strip()}")
                _explain_block(net2.strip(), label=f"Network B — {net2.strip()}")

        except ValueError as exc:
            st.error(str(exc))


# ══════════════════════════════════════════════════════════════════════════════
# Tab 6 — Quiz
# ══════════════════════════════════════════════════════════════════════════════
with tabs[5]:
    st.subheader("Subnetting Quiz")
    st.caption("CCNA-style flash cards — answer is format- and case-insensitive.")

    # Persist state across reruns
    if "quiz_q" not in st.session_state:
        st.session_state.quiz_q = generate_quiz_question()
        st.session_state.quiz_answered = False
        st.session_state.quiz_result = None
        st.session_state.quiz_score = [0, 0]  # [correct, total]

    q = st.session_state.quiz_q

    st.markdown(f"**{q['question']}**")
    if q["cidr"]:
        st.caption(f"CIDR: `{q['cidr']}`")

    answer_in = st.text_input(
        "Your answer",
        key="quiz_answer",
        disabled=st.session_state.quiz_answered,
        placeholder="e.g. 192.168.0.0  or  /26  or  62",
    )

    b_submit, b_next = st.columns(2)
    submit_clicked = b_submit.button(
        "Submit", key="quiz_submit",
        disabled=st.session_state.quiz_answered,
        use_container_width=True,
    )
    next_clicked = b_next.button("Next →", key="quiz_next", use_container_width=True)

    if submit_clicked and answer_in.strip():
        res = check_quiz_answer(q, answer_in)
        st.session_state.quiz_result = res
        st.session_state.quiz_answered = True
        st.session_state.quiz_score[1] += 1
        if res["correct"]:
            st.session_state.quiz_score[0] += 1

    if st.session_state.quiz_answered and st.session_state.quiz_result:
        res = st.session_state.quiz_result
        if res["correct"]:
            st.success(f"✅ Correct! — `{res['expected']}`")
        else:
            st.error(
                f"❌ Incorrect · expected `{res['expected']}` · "
                f"you answered `{res['user_answer']}`"
            )
            # Always show walkthrough on a wrong answer (auto-open)
            if res["explanation"] and q["cidr"]:
                with st.expander("Binary walkthrough", expanded=True):
                    st.code(res["explanation"], language=None)

    if next_clicked:
        st.session_state.quiz_q = generate_quiz_question()
        st.session_state.quiz_answered = False
        st.session_state.quiz_result = None
        st.rerun()

    # Score footer
    st.divider()
    correct, total = st.session_state.quiz_score
    pct = int(correct / total * 100) if total else 0
    st.metric("Score", f"{correct} / {total}", delta=f"{pct}%" if total else None)
