# subnet.py — Python Subnetting Tool

A command-line subnetting toolkit designed to grow into a paid web app.
All maths live in `subnet_core.py` (pure functions, no I/O) so they can be
imported directly by any future API layer without modification.

## Install

```bash
git clone https://github.com/braydenk-dev/subnet-calc.git
cd subnet-calc
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt       # rich + streamlit
pip install -r requirements-dev.txt   # pytest (tests only)
```

No internet connection needed after clone. `rich` is optional — the tool
falls back to plain aligned text if it is unavailable. `pytest` is only
needed to run the test suite.

## Run the web app

```bash
pip install -r requirements.txt
streamlit run app.py
```

Opens at `http://localhost:8501`. Tabs: **Info**, **VLSM**, **Split**,
**Summarize**, **Check Overlap**, **Quiz** — each with an Explain toggle
that shows the CCNA binary walkthrough.

## Usage

### `info` — full subnet information

```
python3 subnet.py info 192.168.10.77/26
python3 subnet.py info 192.168.10.77/26 --explain
python3 subnet.py info 2001:db8::/32           # IPv6
```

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

The boundary arrow and all block-size math always use the **correct octet**
for any prefix, including /9, /12, /20 (non-4th-octet boundaries).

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
wildcard mask, and prefix-from-mask. Accepts multiple answer formats:

| You type        | Accepted for          |
|-----------------|-----------------------|
| `192.168.10.64` | network address       |
| `/26`           | prefix length         |
| `26`            | prefix length         |
| `255.255.255.192` | subnet mask         |
| `62`            | usable host count     |
| `62 hosts`      | usable host count     |

Type `q` to quit and see your score.

## Running tests

```bash
.venv/bin/pytest tests/ -v
```

103 tests covering all eight core functions, edge cases (/31 RFC 3021, /32,
octet-boundary prefixes /8/16/24), and all five quiz answer format variants.

## Project structure

```
subnet_core.py           Pure subnetting functions — no I/O
subnet.py                CLI wrapper (argparse + rich)
app.py                   Streamlit web UI (6 tabs, Explain toggles)
tests/
  __init__.py
  test_subnet_core.py    pytest suite (103 tests)
requirements.txt         rich, streamlit
requirements-dev.txt     pytest
.afk/plans/
  python-subnetting-tool.md   Full design plan and decisions
README.md                This file
```

## API-ready design

`subnet_core.py` exports pure functions returning plain Python dicts and
lists. A future FastAPI or Flask layer needs no changes to the core:

```python
from subnet_core import subnet_info, vlsm_allocate, explain_info

@app.get("/info/{cidr:path}")
def info(cidr: str):
    return subnet_info(cidr)

@app.post("/vlsm")
def vlsm(network: str, hosts: list[int]):
    return vlsm_allocate(network, hosts)
```

## Edge cases

| Prefix | Behaviour |
|--------|-----------|
| `/31`  | 2 usable hosts (RFC 3021); no traditional broadcast |
| `/32`  | 1 host; no block-size concept |
| `/8`, `/16`, `/24` | Octet-boundary prefixes; block size 256 |
| IPv6   | `subnet_mask`, `wildcard_mask`, `block_size`, `address_class` return `"N/A"` |
