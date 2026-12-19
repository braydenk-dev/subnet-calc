"""
app.py — Streamlit web UI for the subnet-tool.

Tabs
----
1. Subnet Info   — full subnet breakdown + optional binary walkthrough
2. VLSM          — variable-length subnet allocation
3. Split         — equal-split a network
4. Summarize     — find the best summary route
5. Check         — relationship between two networks
6. Quiz          — CCNA-style flash-card quiz
"""

import streamlit as st
from subnet_core import (
    subnet_info,
    explain_info,
    vlsm_allocate,
    split_network,
    summarize_networks,
    check_networks,
    generate_quiz_question,
    check_quiz_answer,
)

# ── Page config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="Subnet Tool",
    page_icon="🌐",
    layout="centered",
)

st.title("🌐 Subnet Tool")
st.caption("A CCNA-ready subnetting toolkit — CLI + Web")

tabs = st.tabs(["Subnet Info", "VLSM", "Split", "Summarize", "Check", "Quiz"])

# ── Helpers ───────────────────────────────────────────────────────────────────

def _badge(label: str, value: str) -> None:
    st.markdown(
        f"<div style='margin-bottom:4px'>"
        f"<span style='color:#888;font-size:0.8rem'>{label}</span><br/>"
        f"<code style='font-size:1rem'>{value}</code></div>",
        unsafe_allow_html=True,
    )


def _relation_color(rel: str) -> str:
    return {
        "equal": "🟢",
        "contains": "🔵",
        "contained_by": "🔵",
        "overlap": "🟡",
        "disjoint": "⚫",
    }.get(rel, "⚪")


# ── Tab 1 — Subnet Info ───────────────────────────────────────────────────────
with tabs[0]:
    st.subheader("Subnet Info")
    cidr = st.text_input(
        "CIDR (IPv4 or IPv6)",
        value="192.168.10.77/26",
        placeholder="e.g. 10.0.0.0/8 or 2001:db8::/32",
        key="info_cidr",
    )
    explain = st.checkbox("Show binary walkthrough (IPv4 only)", key="info_explain")

    if st.button("Calculate", key="info_btn"):
        if not cidr.strip():
            st.warning("Enter a CIDR block first.")
        else:
            try:
                info = subnet_info(cidr)
                v = info["version"]

                st.success(f"IPv{v} — {cidr.strip()}")

                col1, col2 = st.columns(2)
                with col1:
                    _badge("Network address", info["network_address"])
                    _badge("First usable host", info["first_usable"])
                    _badge("Usable hosts", f"{info['usable_count']:,}")
                    if v == 4:
                        _badge("Subnet mask", info["subnet_mask"])
                        _badge("Address class", info["address_class"])
                with col2:
                    _badge("Broadcast address", info["broadcast_address"])
                    _badge("Last usable host", info["last_usable"])
                    _badge("Total addresses", f"{info['total_addresses']:,}")
                    if v == 4:
                        _badge("Wildcard mask", info["wildcard_mask"])
                        _badge("Block size", str(info["block_size"]))

                cols = st.columns(3)
                cols[0].metric("Prefix", f"/{info['prefix_length']}")
                cols[1].metric("Private", "Yes" if info["is_private"] else "No")
                cols[2].metric("Stdlib verified", "✅" if info["ipaddress_verified"] else "❌")

                if explain:
                    st.markdown("---")
                    st.subheader("Binary walkthrough")
                    lines = explain_info(cidr)
                    st.code("\n".join(lines), language=None)

            except ValueError as exc:
                st.error(str(exc))


# ── Tab 2 — VLSM ─────────────────────────────────────────────────────────────
with tabs[1]:
    st.subheader("VLSM Allocation")
    st.caption("Allocates subnets largest-first to minimise wasted space.")

    base_net = st.text_input(
        "Parent network",
        value="192.168.1.0/24",
        key="vlsm_base",
    )
    hosts_raw = st.text_input(
        "Required hosts per subnet (comma-separated)",
        value="50, 20, 10, 2",
        key="vlsm_hosts",
    )

    if st.button("Allocate", key="vlsm_btn"):
        try:
            counts = [int(x.strip()) for x in hosts_raw.split(",") if x.strip()]
            if not counts:
                st.warning("Enter at least one host count.")
            else:
                result = vlsm_allocate(base_net, counts)
                fits_all = result["fits"]

                if fits_all:
                    st.success(f"All {len(counts)} subnets fit in {result['base']}")
                else:
                    st.error("⚠ Not all subnets fit — some overflowed the parent network.")

                rows = []
                for i, s in enumerate(result["subnets"], 1):
                    rows.append({
                        "#": i,
                        "Hosts req.": s["requested_hosts"],
                        "Network": s["network"],
                        "Mask": f"/{s['prefix']}",
                        "First usable": s["first_usable"],
                        "Last usable": s["last_usable"],
                        "Usable": s["usable_count"],
                        "Fits": "✅" if s["fits"] else "❌",
                    })
                st.dataframe(rows, use_container_width=True, hide_index=True)

        except ValueError as exc:
            st.error(str(exc))


# ── Tab 3 — Split ─────────────────────────────────────────────────────────────
with tabs[2]:
    st.subheader("Split Network")
    split_net = st.text_input(
        "Network to split",
        value="10.0.0.0/24",
        key="split_net",
    )

    mode = st.radio("Split by", ["Number of subnets", "New prefix length"], horizontal=True)

    if mode == "Number of subnets":
        n_subnets = st.number_input(
            "Number of equal subnets (power of 2)",
            min_value=2, max_value=1024, value=4, step=1,
        )
        split_kwargs = {"into": int(n_subnets)}
    else:
        new_pfx = st.number_input("New prefix length", min_value=1, max_value=32, value=26, step=1)
        split_kwargs = {"prefix": int(new_pfx)}

    if st.button("Split", key="split_btn"):
        try:
            subnets = split_network(split_net, **split_kwargs)
            st.success(f"{len(subnets)} subnets")
            st.dataframe(
                [{"#": i + 1, "Subnet": s} for i, s in enumerate(subnets)],
                use_container_width=True,
                hide_index=True,
            )
        except ValueError as exc:
            st.error(str(exc))


# ── Tab 4 — Summarize ─────────────────────────────────────────────────────────
with tabs[3]:
    st.subheader("Summarize Networks")
    st.caption("Find the most specific summary route that covers all inputs.")

    nets_raw = st.text_area(
        "Networks (one per line or comma-separated)",
        value="192.168.0.0/24\n192.168.1.0/24\n192.168.2.0/24\n192.168.3.0/24",
        height=120,
        key="sum_nets",
    )

    if st.button("Summarize", key="sum_btn"):
        try:
            raw_list = [n.strip() for n in nets_raw.replace(",", "\n").splitlines() if n.strip()]
            result = summarize_networks(raw_list)

            st.success(f"Summary route: **{result['summary']}**")

            col1, col2 = st.columns(2)
            col1.metric("Input networks", len(result["input_networks"]))
            col2.metric(
                "Extra addresses covered",
                f"{result['extra_addresses']:,}" if result["covers_extra"] else "None",
            )
            if result["covers_extra"]:
                st.info(
                    f"⚠ The summary includes {result['extra_addresses']:,} addresses "
                    "not in the original list (supernet overshoot is normal)."
                )

            with st.expander("Normalised input networks"):
                for n in result["input_networks"]:
                    st.code(n)

        except ValueError as exc:
            st.error(str(exc))


# ── Tab 5 — Check ─────────────────────────────────────────────────────────────
with tabs[4]:
    st.subheader("Check Network Relationship")

    col1, col2 = st.columns(2)
    net1 = col1.text_input("Network A", value="10.0.0.0/8", key="chk_net1")
    net2 = col2.text_input("Network B", value="10.1.2.0/24", key="chk_net2")

    if st.button("Check", key="chk_btn"):
        try:
            result = check_networks(net1, net2)
            icon = _relation_color(result["relation"])
            st.markdown(f"### {icon} `{result['relation'].upper()}`")
            st.info(result["detail"])
        except ValueError as exc:
            st.error(str(exc))


# ── Tab 6 — Quiz ─────────────────────────────────────────────────────────────
with tabs[5]:
    st.subheader("Subnetting Quiz")
    st.caption("CCNA-style flash cards. Answer is case- and format-insensitive.")

    # Persist question across reruns
    if "quiz_q" not in st.session_state:
        st.session_state.quiz_q = generate_quiz_question()
        st.session_state.quiz_answered = False
        st.session_state.quiz_result = None
        st.session_state.quiz_score = [0, 0]  # [correct, total]

    q = st.session_state.quiz_q
    score = st.session_state.quiz_score

    st.markdown(f"**{q['question']}**")
    if q["cidr"]:
        st.caption(f"CIDR: `{q['cidr']}`")

    answer_input = st.text_input(
        "Your answer",
        key="quiz_answer",
        disabled=st.session_state.quiz_answered,
        placeholder="e.g. 192.168.0.0 or /26 or 62",
    )

    col1, col2 = st.columns([1, 3])
    submit = col1.button("Submit", key="quiz_submit", disabled=st.session_state.quiz_answered)
    next_q = col2.button("Next question →", key="quiz_next")

    if submit and answer_input.strip():
        result = check_quiz_answer(q, answer_input)
        st.session_state.quiz_result = result
        st.session_state.quiz_answered = True
        st.session_state.quiz_score[1] += 1
        if result["correct"]:
            st.session_state.quiz_score[0] += 1

    if st.session_state.quiz_answered and st.session_state.quiz_result:
        res = st.session_state.quiz_result
        if res["correct"]:
            st.success(f"✅ Correct! Answer: `{res['expected']}`")
        else:
            st.error(f"❌ Incorrect. Expected: `{res['expected']}`  |  You answered: `{res['user_answer']}`")
            if res["explanation"]:
                with st.expander("Show walkthrough"):
                    st.code(res["explanation"], language=None)

    if next_q:
        st.session_state.quiz_q = generate_quiz_question()
        st.session_state.quiz_answered = False
        st.session_state.quiz_result = None
        st.rerun()

    st.markdown("---")
    correct, total = score
    pct = int(correct / total * 100) if total else 0
    st.metric(
        "Score",
        f"{correct}/{total}",
        delta=f"{pct}%" if total else None,
        delta_color="normal",
    )
