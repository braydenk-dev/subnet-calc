#!/usr/bin/env python3
"""
subnet.py
=========
Command-line subnetting tool.
All maths live in subnet_core.py; this module handles argument parsing,
output formatting, and I/O only.

Usage
-----
  subnet.py info 192.168.10.77/26 [--explain]
  subnet.py vlsm 10.0.0.0/24 --hosts 50,25,10,2 [--explain]
  subnet.py split 172.16.0.0/16 --into 8 [--explain]
  subnet.py split 172.16.0.0/16 --prefix /20 [--explain]
  subnet.py summarize 192.168.0.0/24 192.168.1.0/24 ... [--explain]
  subnet.py check 10.0.0.0/24 10.0.0.128/25 [--explain]
  subnet.py quiz
"""

from __future__ import annotations

import argparse
import sys

import subnet_core as core

# ── Optional rich import ───────────────────────────────────────────────────
try:
    from rich.console import Console
    from rich.table import Table
    from rich import box as rich_box

    _console = Console()
    RICH = True
except ImportError:
    _console = None  # type: ignore[assignment]
    RICH = False


# ===========================================================================
# Output helpers
# ===========================================================================


def _err(msg: str) -> None:
    print(f"Error: {msg}", file=sys.stderr)
    sys.exit(1)


def _print_lines(lines: list[str]) -> None:
    for line in lines:
        print(line)


def _rprint(text: str) -> None:
    if RICH:
        _console.print(text)
    else:
        # Strip simple rich markup tags before printing
        import re
        text = re.sub(r"\[/?[a-z_ ]+\]", "", text)
        print(text)


def _print_table(
    headers: list[str],
    rows: list[list[str]],
    title: str = "",
) -> None:
    if RICH:
        t = Table(
            title=title or None,
            box=rich_box.SIMPLE,
            show_header=True,
            header_style="bold cyan",
        )
        for h in headers:
            t.add_column(h)
        for row in rows:
            t.add_row(*row)
        _console.print(t)
    else:
        all_rows = [headers] + rows
        col_w = [
            max(len(str(r[i])) for r in all_rows) + 2
            for i in range(len(headers))
        ]
        if title:
            print(f"\n{title}")
        print("  " + "  ".join(h.ljust(col_w[i]) for i, h in enumerate(headers)))
        print("  " + "  ".join("-" * col_w[i] for i in range(len(headers))))
        for row in rows:
            print("  " + "  ".join(str(v).ljust(col_w[i]) for i, v in enumerate(row)))


def _print_kv(rows: list[tuple[str, str]], title: str = "") -> None:
    """Two-column key/value table."""
    _print_table(["Field", "Value"], [[k, v] for k, v in rows], title=title)


def _maybe_explain(cidr: str, explain: bool) -> None:
    if explain:
        print()
        _print_lines(core.explain_info(cidr))


# ===========================================================================
# Subcommand handlers
# ===========================================================================


def cmd_info(args: argparse.Namespace) -> None:
    try:
        info = core.subnet_info(args.cidr)
    except ValueError as exc:
        _err(str(exc))

    if info["version"] == 4:
        rows: list[tuple[str, str]] = [
            ("Network address",   info["network_address"]),
            ("Broadcast address", info["broadcast_address"]),
            ("Subnet mask",       info["subnet_mask"]),
            ("Wildcard mask",     info["wildcard_mask"]),
            ("Prefix length",     f"/{info['prefix_length']}"),
            ("First usable host", info["first_usable"]),
            ("Last usable host",  info["last_usable"]),
            ("Usable hosts",      f"{info['usable_count']:,}"),
            ("Total addresses",   f"{info['total_addresses']:,}"),
            ("Block size",        str(info["block_size"])),
            ("Address class",     info["address_class"]),
            ("Scope",             "Private" if info["is_private"] else "Public"),
            ("Verified",          "\u2713 stdlib" if info["ipaddress_verified"] else "\u2717"),
        ]
    else:
        rows = [
            ("Network address",   info["network_address"]),
            ("Broadcast address", info["broadcast_address"]),
            ("Prefix length",     f"/{info['prefix_length']}"),
            ("First usable host", info["first_usable"]),
            ("Last usable host",  info["last_usable"]),
            ("Usable hosts",      f"{info['usable_count']:,}"),
            ("Total addresses",   f"{info['total_addresses']:,}"),
            ("Scope",             "Private" if info["is_private"] else "Public"),
        ]

    _print_kv(rows, title=f"Subnet: {args.cidr}")
    _maybe_explain(args.cidr, args.explain)


def cmd_vlsm(args: argparse.Namespace) -> None:
    try:
        counts = [int(h.strip()) for h in args.hosts.split(",")]
    except ValueError:
        _err("--hosts must be comma-separated integers, e.g. 50,25,10,2")

    try:
        result = core.vlsm_allocate(args.network, counts)
    except ValueError as exc:
        _err(str(exc))

    headers = [
        "#", "Requested", "Prefix",
        "Network", "Broadcast", "First Host", "Last Host", "Usable",
    ]
    rows: list[list[str]] = []
    for i, s in enumerate(result["subnets"], 1):
        if s["fits"]:
            rows.append([
                str(i),
                f"{s['requested_hosts']} hosts",
                f"/{s['prefix']}",
                s["network"],
                s["broadcast"],
                s["first_usable"],
                s["last_usable"],
                str(s["usable_count"]),
            ])
        else:
            rows.append([
                str(i),
                f"{s['requested_hosts']} hosts",
                f"/{s['prefix']}",
                "OVERFLOW", "", "", "", "",
            ])

    _print_table(headers, rows, title=f"VLSM: {args.network}")
    print()
    if result["fits"]:
        print(f"  \u2713 All subnets fit within {args.network}")
    else:
        print(f"  \u2717 WARNING: not all subnets fit within {args.network}")

    if args.explain:
        for s in result["subnets"]:
            if s.get("fits") and s["network"] != "OVERFLOW":
                cidr = f"{s['network']}/{s['prefix']}"
                print()
                _print_lines(core.explain_info(cidr))


def cmd_split(args: argparse.Namespace) -> None:
    into = args.into
    prefix = args.prefix
    if prefix is not None:
        prefix = int(str(prefix).lstrip("/"))

    try:
        subnets = core.split_network(args.network, into=into, prefix=prefix)
    except ValueError as exc:
        _err(str(exc))

    new_pfx = subnets[0].split("/")[1] if subnets else "?"
    title = f"Split: {args.network}  \u2192  {len(subnets)} \u00d7 /{new_pfx}"
    print(f"\n{title}")
    print("  " + "\u2500" * (len(title)))
    for s in subnets:
        print(f"  {s}")

    if args.explain and subnets:
        print()
        _print_lines(core.explain_info(subnets[0]))


def cmd_summarize(args: argparse.Namespace) -> None:
    try:
        result = core.summarize_networks(args.networks)
    except ValueError as exc:
        _err(str(exc))

    print(f"\nSummary route : {result['summary']}")
    print(f"Input networks: {', '.join(result['input_networks'])}")
    if result["covers_extra"]:
        print(
            f"  \u26a0  Warning: summary covers "
            f"{result['extra_addresses']:,} extra addresses not in the input."
        )
    else:
        print("  \u2713  Summary exactly covers all input networks (no extra space).")

    if args.explain:
        print()
        _print_lines(core.explain_info(result["summary"]))


def cmd_check(args: argparse.Namespace) -> None:
    try:
        result = core.check_networks(args.net1, args.net2)
    except ValueError as exc:
        _err(str(exc))

    print(f"\n{args.net1}  \u2194  {args.net2}")
    print(f"  Relation : {result['relation']}")
    print(f"  Detail   : {result['detail']}")

    if args.explain:
        for cidr in (args.net1, args.net2):
            print()
            _print_lines(core.explain_info(cidr))


def cmd_quiz(_args: argparse.Namespace) -> None:
    print("\nSubnetting Quiz  (type 'q' to quit)\n" + "\u2500" * 36)
    correct = total = 0

    while True:
        total += 1
        q = core.generate_quiz_question()
        print(f"\nQ{total}: {q['question']}")

        try:
            user = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            total -= 1
            break

        if user.lower() in ("q", "quit", "exit"):
            total -= 1
            break

        result = core.check_quiz_answer(q, user)

        if result["correct"]:
            correct += 1
            print("  \u2713 Correct!")
        else:
            print(f"  \u2717 Incorrect. The answer is: {result['expected']}")
            if result["explanation"]:
                print()
                for line in result["explanation"].splitlines()[:25]:
                    print(f"    {line}")

    if total:
        pct = 100 * correct / total
        print(f"\nScore: {correct}/{total}  ({pct:.1f}%)")
    else:
        print("\nNo questions answered.")


# ===========================================================================
# Argument parser
# ===========================================================================


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="subnet.py",
        description=(
            "Python subnetting tool — info, VLSM, split, summarize, check, quiz."
        ),
    )
    sub = p.add_subparsers(dest="command", required=True)

    # info
    p_info = sub.add_parser("info", help="Full subnet info for a CIDR.")
    p_info.add_argument("cidr", help="IP/prefix, e.g. 192.168.10.77/26")
    p_info.add_argument(
        "--explain", action="store_true", help="Show CCNA binary walkthrough."
    )

    # vlsm
    p_vlsm = sub.add_parser("vlsm", help="VLSM allocation.")
    p_vlsm.add_argument("network", help="Parent network, e.g. 10.0.0.0/24")
    p_vlsm.add_argument(
        "--hosts",
        required=True,
        help="Comma-separated host counts, e.g. 50,25,10,2",
    )
    p_vlsm.add_argument("--explain", action="store_true")

    # split
    p_split = sub.add_parser("split", help="Split a network into equal subnets.")
    p_split.add_argument("network", help="Network to split, e.g. 172.16.0.0/16")
    grp = p_split.add_mutually_exclusive_group(required=True)
    grp.add_argument(
        "--into", type=int, metavar="N",
        help="Number of equal subnets (must be a power of 2).",
    )
    grp.add_argument(
        "--prefix", metavar="/P",
        help="New prefix length, e.g. /20 or 20",
    )
    p_split.add_argument("--explain", action="store_true")

    # summarize
    p_sum = sub.add_parser("summarize", help="Find the best summary route.")
    p_sum.add_argument("networks", nargs="+", help="Two or more networks.")
    p_sum.add_argument("--explain", action="store_true")

    # check
    p_chk = sub.add_parser(
        "check", help="Check overlap / containment between two networks."
    )
    p_chk.add_argument("net1", help="First network.")
    p_chk.add_argument("net2", help="Second network.")
    p_chk.add_argument("--explain", action="store_true")

    # quiz
    sub.add_parser("quiz", help="Interactive subnetting quiz.")

    return p


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    dispatch = {
        "info":      cmd_info,
        "vlsm":      cmd_vlsm,
        "split":     cmd_split,
        "summarize": cmd_summarize,
        "check":     cmd_check,
        "quiz":      cmd_quiz,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
