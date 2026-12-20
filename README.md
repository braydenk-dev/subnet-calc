# subnet.py — Python Subnetting Tool

A command-line subnetting toolkit with full IPv4 and IPv6 support, designed
to grow into a paid web app.  All maths live in `subnet_core.py` (pure
functions, no I/O) so they can be imported directly by any future API layer
without modification.

## Install

```bash
git clone https://github.com/braydenk-dev/subnet-calc.git
cd subnet-calc
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt       # rich + streamlit
pip install -r requirements-dev.txt   # pytest + hypothesis (tests only)
```

No internet connection needed after clone.  `rich` is optional — the tool
falls back to plain aligned text if it is unavailable.  `pytest` and
`hypothesis` are only needed to run the test suite.

## Run the web app

```bash
pip install -r requirements.txt
streamlit run app.py
```

Opens at `http://localhost:8501`. Tabs: **Info**, **VLSM**, **Split**,
**Summarize**, **Check Overlap**, **Quiz**, **IPv6** — each with an Explain
toggle that shows the binary / hex-nibble walkthrough.

## Usage — IPv4

### `info` — full subnet information

```
python3 subnet.py info 192.168.10.77/26
python3 subnet.py info 192.168.10.77/26 --explain
python3 subnet.py info 2001:db8::/32           # IPv6 — see below
```

IPv4 output includes a **Special Range** field that labels the address per
RFC 6890 / IANA:

| Label | Range |
|---|---|
| Private (RFC 1918) | 10/8, 172.16/12, 192.168/16 |
| Loopback (RFC 1122) | 127/8 |
| Link-Local (RFC 3927) | 169.254/16 |
| CGNAT / Shared (RFC 6598) | 100.64/10 |
| Documentation (RFC 5737) | 192.0.2/24, 198.51.100/24, 203.0.113/24 |
| Multicast (RFC 1112) | 224/4 |
| Reserved / Class E | 240/4 |
| Limited Broadcast | 255.255.255.255/32 |
| Public | (everything else) |

The `--explain` flag prints a CCNA-style binary walkthrough:

```
Step 1 — IP address in binary
  192     .168     .10      .77
  11000000.10101000.00001010.01001101

Step 2 — Subnet mask (/26) in binary
  255     .255     .255     .192
  11111111.11111111.11111111.11000000
                               ^^
                     Network | Host boundary (bit 26) — in the 4th octet

Step 3 — AND the IP with the mask → network address
  11000000.10101000.00001010.01001101   ← IP
  11111111.11111111.11111111.11000000   ← Mask
  ───────────────────────────────────
  11000000.10101000.00001010.01000000   → 192.168.10.64

Step 4 — Block size = 256 − 192 = 64  (in the 4th octet)
  Blocks in 4th octet: 0, 64, 128, 192
  Octet-4 value 77 falls in the 64 block

Step 5 — Broadcast = next block − 1 = 192.168.10.127

Step 6 — Usable range: 192.168.10.65 → 192.168.10.126  (62 hosts)
```

### `vlsm` — Variable Length Subnet Masking

```
python3 subnet.py vlsm 10.0.0.0/24 --hosts 50,25,10,2
python3 subnet.py vlsm 10.0.0.0/24 --hosts 50,25,10,2 --explain
```

Allocates subnets largest-first. Warns clearly if the requests exceed the
parent network. Original order is preserved in the output.

### `split` — equal-size split

```
python3 subnet.py split 172.16.0.0/16 --into 8
python3 subnet.py split 172.16.0.0/16 --prefix /20
```

`--into N` requires N to be a power of 2.  
`--prefix /P` accepts the slash or just the number.

### `summarize` — best summary route

```
python3 subnet.py summarize 192.168.0.0/24 192.168.1.0/24
python3 subnet.py summarize 192.168.0.0/24 192.168.1.0/24 192.168.2.0/24
```

Warns when the summary route covers extra address space not in the input.

### `check` — overlap / containment

```
python3 subnet.py check 10.0.0.0/24 10.0.0.128/25
python3 subnet.py check 10.0.0.0/24 10.0.1.0/24
```

Reports one of five relations: `equal`, `contains`, `contained_by`,
`overlap`, or `disjoint` (with adjacent note when applicable).

### `quiz` — interactive practice

```
python3 subnet.py quiz
```

Random questions on network address, broadcast, usable hosts, subnet mask,
wildcard mask, and prefix-from-mask.  Type `q` to quit and see your score.

## Usage — IPv6

### `info` — rich IPv6 subnet info

```
python3 subnet.py info 2001:db8:abcd:12::/64
python3 subnet.py info 2001:db8:abcd:12::/64 --explain
```

Returns compressed (RFC 5952) and fully-expanded forms, last address, total
addresses, number of /64s contained, and address type:

| Type | Range |
|---|---|
| Global Unicast | 2000::/3 |
| Link-Local | fe80::/10 |
| Unique Local (ULA) | fc00::/7 |
| Multicast | ff00::/8 |
| Loopback | ::1/128 |
| Unspecified | ::/128 |
| Documentation | 2001:db8::/32 |
| IPv4-Mapped | ::ffff:0:0/96 |

`--explain` shows a hex-nibble walkthrough (where the prefix cuts, N vs H
boundaries, expanded addresses).

### `eui64` — EUI-64 interface address from a MAC

```
python3 subnet.py eui64 2001:db8:1:1::/64 --mac 00:1A:2B:3C:4D:5E
python3 subnet.py eui64 2001:db8:1:1::/64 --mac 00:1A:2B:3C:4D:5E --explain
```

Derives a host address per RFC 4291 §2.5.1: split MAC, insert FF:FE, flip
the U/L bit, combine with the /64 prefix.  `--explain` shows each step.

### `split6` — split an IPv6 network

```
python3 subnet.py split6 2001:db8:abcd::/48 --prefix /64 --show 10
```

Shows the total subnet count and the first N — never lists millions.

### `plan6` — hierarchical addressing plan

```
python3 subnet.py plan6 2001:db8:abcd::/48 --sites 4 --vlans 20
```

Allocates site and VLAN prefixes on **nibble boundaries** (multiples of 4
bits, one hex digit) so every boundary is human-readable.  Host subnets are
always /64.  Point-to-point links use /127 (RFC 6164).

### `ula` — random Unique Local Address

```
python3 subnet.py ula
```

Generates a random ULA /48 per RFC 4193 (`fd00::/8`, 40 random bits for the
global ID).  Not globally routable; suitable for private / lab use.

### `ptr` — reverse DNS name

```
python3 subnet.py ptr 192.0.2.1
python3 subnet.py ptr 2001:db8::1
```

Returns the `in-addr.arpa` (IPv4) or `ip6.arpa` (IPv6) PTR record name.
Delegated entirely to `ipaddress.reverse_pointer` — always correct.

## Running tests

```bash
.venv/bin/pytest tests/ -v
```

**214 tests** — 103 original IPv4 tests plus:

- `TestIPv4SpecialRanges` — RFC 6890 / IANA table (21 parametrized cases)
- `TestIPv6Info`, `TestIPv6EUI64`, `TestIPv6Split`, `TestIPv6Plan`,
  `TestIPv6ULA`, `TestPTRRecord`, `TestExplainIPv6`
- `tests/test_properties.py` — **hypothesis** property tests (500 examples
  each): every core function compared against Python's `ipaddress` stdlib as
  the source of truth across thousands of random IPv4/IPv6 networks

## Accuracy guarantee

`subnet_core.py` uses Python's `ipaddress` module for all address arithmetic.
Hand-written logic (explain output, planning, EUI-64 steps) is cross-checked
against `ipaddress` before being returned, and every public function sets
`ipaddress_verified: True` in its result dict.  Hypothesis property tests
verify this contract holds for thousands of random inputs.

## Project structure

```
subnet_core.py           Pure subnetting functions — no I/O
subnet.py                CLI wrapper (argparse + rich)
app.py                   Streamlit web UI (7 tabs, Explain toggles)
tests/
  __init__.py
  test_subnet_core.py    pytest suite (fixed cases, 180 tests)
  test_properties.py     hypothesis property tests (34 tests, 500 ex each)
requirements.txt         rich, streamlit
requirements-dev.txt     pytest, hypothesis
README.md                This file
```

## API-ready design

`subnet_core.py` exports pure functions returning plain Python dicts and
lists. A future FastAPI or Flask layer needs no changes to the core:

```python
from subnet_core import (
    subnet_info, vlsm_allocate, explain_info,
    ipv6_info, ipv6_eui64, ipv6_split, ipv6_plan, ipv6_ula, ptr_record,
)

@app.get("/info/{cidr:path}")
def info(cidr: str):
    return subnet_info(cidr)   # IPv4 or IPv6 — auto-detected

@app.get("/ipv6/info/{cidr:path}")
def ipv6_info_route(cidr: str):
    return ipv6_info(cidr)

@app.get("/ipv6/eui64")
def eui64(cidr: str, mac: str):
    return ipv6_eui64(cidr, mac)
```

## Edge cases

| Prefix | Behaviour |
|--------|-----------|
| `/31`  | 2 usable hosts (RFC 3021); no traditional broadcast |
| `/32`  | 1 host; no block-size concept |
| `/8`, `/16`, `/24` | Octet-boundary prefixes; block size 256 |
| IPv6 `subnet_info()` | `subnet_mask`, `wildcard_mask`, `block_size`, `address_class` return `"N/A"`; use `ipv6_info()` for rich IPv6 data |
| IPv6 `/128` | `num_slash64s` = 0 (smaller than a /64) |
| IPv6 `plan6` overflow | Raises `ValueError` when site+VLAN bits exceed 64 |
| IPv6 `split6` large networks | Returns count + first N only — never materialises millions |
