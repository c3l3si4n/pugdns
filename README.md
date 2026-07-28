<div align="center">
  <img src="pug.png" alt="pugDNS logo" width="128" />
  <h1>pugDNS</h1>
  <p><strong>Push DNS at line rate without pushing every packet through the Linux UDP stack.</strong></p>
</div>

pugDNS is a high-performance bulk DNS resolver for Linux, built in **Rust** and powered by **AF_XDP** and **eBPF/XDP**. It constructs Ethernet, IPv4, UDP, and DNS packets in user space, submitting them to AF_XDP rings to bypass the standard UDP socket path. Replies are captured at the XDP layer and evaluated by a highly concurrent in-flight query engine.

Designed for large-scale DNS reconnaissance, pugDNS processes millions of records in seconds rather than issuing synchronous socket calls. In 1 Gbit/s benchmarks, it evaluated **115,593 names/s** with **100% response coverage** and **zero AF_XDP TX drops**.

> **Note:** Use pugDNS only for infrastructure auditing and targets you are explicitly authorized to query.

## What makes it different


- **Packet I/O**: Packets travel via AF_XDP rings instead of the normal kernel UDP socket path.
- **Receive Filtering**: XDP admits IPv4/UDP DNS replies matching pugDNS's reserved port window; all unrelated traffic stays on the normal Linux host stack.
- **Packet Creation**: High-throughput packet assembly using reusable Ethernet/IPv4/UDP templates and direct DNS wire encoding.
- **Same-Zone Scans**: Cached wire-format apexes; only the changing leftmost label is encoded per query.
- **Concurrency**: Bounded in-flight scheduler keyed by source port and DNS ID, avoiding the overhead of one thread or socket per name.
- **Retries**: Deadline-driven scheduler with automatic resolver rotation and strict response ownership checks via port, ID, and question validation.
- **Output**: Dedicated bounded writer thread employing 64 KiB buffering with support for structured JSONL or a parse-light names-only output format.
- **Resolution**: Supports both fast direct/recursive transport and a built-in iterative resolution engine.
- **Observability**: Rich built-in metrics spanning domain, packet, byte, retry, drop, CPU, memory, cache, fanout, and XDP-level counters.

## Quick start

Input files contain one DNS name or IPv4 server per line:

```text
# domains.txt
www.example.com
api.example.com

# resolvers.txt
1.1.1.1
8.8.8.8
```

Check the host before attaching XDP:

```bash
sudo ./pugdns --doctor \
  --interface eth0 \
  --domains domains.txt \
  --nameservers resolvers.txt \
  --output results.jsonl \
  --metrics-file metrics.json
```

Run a recursive-resolver scan:

```bash
sudo ./pugdns \
  --interface eth0 \
  --domains domains.txt \
  --nameservers resolvers.txt \
  --query-type AAAA \
  --output results.jsonl \
  --metrics-file metrics.json
```

Recursive scans default to `A`. Set `--query-type AAAA` for IPv6 address
records. Iterative scans currently support `A` only.

Or resolve iteratively from the DNS root without a recursive resolver list:

```bash
sudo ./pugdns \
  --resolve-mode iterative \
  --interface eth0 \
  --domains domains.txt \
  --output results.jsonl \
  --metrics-file metrics.json
```

## Architecture

```mermaid
flowchart LR
    A[Domain input] --> B[Normalize + schedule]
    B --> C[DNS wire encoder]
    C --> D[Reusable Ethernet/IP/UDP template]
    D --> E[AF_XDP TX rings]
    E --> F[NIC]
    F --> G[eBPF/XDP DNS gate]
    G -->|matching DNS traffic| H[XSK map / AF_XDP RX rings]
    G -->|everything else| I[Normal Linux network stack]
    H --> J[Port + DNS ID ownership match]
    J --> K[Question and source validation]
    K --> L[DNS parser]
    L --> M[Async JSONL / names writer]
    J --> N[Retry deadlines]
    N --> D
```

### 1. Encode once, patch what changes

pugDNS does not build a general-purpose DNS object and ask the kernel to serialize a UDP datagram for every query. `PacketTemplate` keeps the invariant Ethernet, IPv4, and UDP header bytes ready. The hot path patches the destination IP, source port, IP ID, lengths, and checksums into caller-owned buffers.

The DNS encoder also writes directly into a reusable byte array. For the common `word.target.com` workload, `SameApexQueryEncoder` caches `target.com` in DNS wire format and writes only the leftmost label plus the per-query header. Queries that do not fit that shape fall back to the general direct wire encoder.

### 2. Submit and receive in batches

Frames are submitted to AF_XDP TX rings without traversing the normal kernel UDP socket machinery. pugDNS round-robins available queues, coalesces queue kicks, drains RX rings in batches, and keeps bounded pressure on the NIC rather than creating a goroutine, task, or socket for each name.

AF_XDP does not guarantee zero-copy on every driver or in generic XDP mode. The speedup comes from the ring-oriented data path, reused buffers, reduced kernel-stack work, and less per-query bookkeeping—not from pretending every machine has the same driver capabilities.

### 3. Filter early without stealing the host's traffic

The XDP program bounds-checks Ethernet, IPv4, UDP, and DNS lengths before redirecting traffic. It accepts UDP replies from source port 53 to pugDNS's reserved destination-port window and redirects those packets through the queue's XSK map. Non-DNS and non-matching packets return `XDP_PASS` and continue through the host network stack.

The Rust receive path validates the source resolver, destination port, DNS ID, question name, and query type before completing an in-flight request. Stale, mismatched, malformed, and late packets cannot silently satisfy the wrong name. Iterative mode can additionally activate eBPF maps keyed by port or by `(port, DNS ID)` for stricter early filtering.

### 4. Keep the scheduler compact

Recursive mode uses a fixed pending-slot structure indexed by DNS ID and combines the DNS ID with a rotating source port for query identity. The main loop fills the configured in-flight window, flushes touched TX queues, drains replies, and resubmits only deadlines that have expired. Resolver health and retry history stay in the scheduler instead of being spread across thousands of independent timers.

### 5. Parse only what the requested output needs

Full JSON output uses the complete DNS parser and preserves answers, authority records, additionals, RCODEs, and structured records. Recursive names mode validates the wire question and reads the response code without constructing a full DNS message. A dedicated bounded writer thread absorbs serialization and file-I/O jitter while applying backpressure instead of allowing unbounded memory growth.

## Resolver engines

### Direct and recursive transport

Recursive mode is the high-throughput packet engine. Point it at recursive resolvers for ordinary bulk resolution, or at authoritative server IPs with the RD bit disabled for same-zone enumeration. It maintains a bounded in-flight window, rotates servers on retries, validates reply ownership, and can use the same-apex encoder.

Best for:

- Large candidate lists against trusted recursive resolvers.
- Authorized direct-authoritative enumeration.
- Workloads where maximum response throughput matters.

### Iterative resolution

Iterative mode ignores the recursive resolver list and performs the delegation walk itself:

1. Start from root hints.
2. Follow TLD and authoritative referrals.
3. Parse and cache glue and nameserver addresses.
4. Score authorities by observed health and RTT.
5. Bound fanout and pace hedged requests.
6. Resolve no-glue nameserver addresses when required.
7. Stop at CNAME by default or chase it when configured.

The default fused engine combines evented AF_XDP completions with iterative state transitions. Zone-cut, nameserver-address, and authority-health metadata can be persisted in a warm cache between runs. Authority-IP, prefix, and zone budgets prevent iterative fanout from becoming uncontrolled amplification.

Iterative mode trades raw one-hop throughput for independence from public recursive resolvers and richer control over delegation behavior.

## Performance

pugDNS was benchmarked against industry standards evaluating authoritative DNS targets on a host with a 1 Gbit/s NIC.

### Throughput at a glance (500K targets)

| Target | Tool | Names/s | Response success | Wall | Peak RSS |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `google.com` | **pugDNS** | **107,040** | **100.0%** | **4.6s** | 140 MiB |
| | MassDNS | 90,530 | 100.0% | 5.5s | **51 MiB** |
| | ZDNS | 40,677 | 99.9% | 12.3s | 391 MiB |
| `microsoft.com` | **pugDNS** | **93,939** | **100.0%** | **5.3s** | 143 MiB |
| | ZDNS | 40,884 | 99.5% | 12.2s | 383 MiB |
| | MassDNS | 8,284 | 89.3% | 60.3s | **51 MiB** |

> *pugDNS recorded zero AF_XDP TX drops across all benchmark runs, leading the 500K throughput results while maintaining complete response coverage.*

**Response success** means a terminal `NOERROR` or `NXDOMAIN` from a configured authoritative endpoint, not a discovered subdomain or a guarantee that the AA flag was set.

<details>
<summary><strong>View detailed 10K / 100K / 500K matrix and methodology</strong></summary>

### Raw 500K result

Direct-to-authoritative-endpoint `A` queries, a configured maximum of three retries after the initial attempt, no active direct-scan client rate limit, CNAME chasing disabled, and native JSONL output:

| Target | Tool | Wall | Names/s | Response success | Failed | A/CNAME names | Peak RSS |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `google.com` | MassDNS | 5.523 s | 90,530 | 500,000 | 0 | 404 | 51.5 MiB |
| `google.com` | **pugDNS** | **4.671 s** | **107,040** | **500,000** | **0** | **404** | 140.2 MiB |
| `google.com` | ZDNS | 12.292 s | 40,677 | 499,744 | 256 | 404 | 391.7 MiB |
| `microsoft.com` | MassDNS | 60.359 s | 8,284 | 446,283 | 53,717 | 1,009 | 51.2 MiB |
| `microsoft.com` | **pugDNS** | **5.323 s** | **93,939** | **500,000** | **0** | **1,333** | 143.2 MiB |
| `microsoft.com` | ZDNS | 12.230 s | 40,884 | 497,419 | 2,581 | 1,333 | 383.3 MiB |

pugDNS recorded zero AF_XDP TX drops in all six benchmark runs.

### Full 10K / 100K / 500K comparison

Each result cell is `wall time · names/s · response success / failed · A/CNAME names`.

| Target | Inputs | MassDNS | **pugDNS** | ZDNS |
| :--- | ---: | :--- | :--- | :--- |
| `google.com` | 10,000 | 4.121 s · 2,427/s · 10,000 / 0 · 274 | **0.264 s · 37,872/s · 10,000 / 0 · 274** | 0.567 s · 17,637/s · 10,000 / 0 · 274 |
| `google.com` | 100,000 | 4.121 s · 24,266/s · 100,000 / 0 · 375 | 2.417 s · 41,367/s · 100,000 / 0 · 375 | **2.379 s · 42,039/s** · 99,999 / 1 · 375 |
| `google.com` | 500,000 | 5.523 s · 90,530/s · 500,000 / 0 · 404 | **4.671 s · 107,040/s · 500,000 / 0 · 404** | 12.292 s · 40,677/s · 499,744 / 256 · 404 |
| `microsoft.com` | 10,000 | 8.077 s · 1,238/s · 2,026 / 7,974 · 154 | **0.264 s · 37,864/s · 10,000 / 0 · 523** | 0.515 s · 19,432/s · 10,000 / 0 · 523 |
| `microsoft.com` | 100,000 | 28.210 s · 3,545/s · 72,034 / 27,966 · 315 | **0.865 s · 115,593/s · 100,000 / 0 · 765** | 4.090 s · 24,451/s · 99,663 / 337 · 765 |
| `microsoft.com` | 500,000 | 60.359 s · 8,284/s · 446,283 / 53,717 · 1,009 | **5.323 s · 93,939/s · 500,000 / 0 · 1,333** | 12.230 s · 40,884/s · 497,419 / 2,581 · 1,333 |

**Response success** means a terminal `NOERROR` or `NXDOMAIN` from a configured authoritative endpoint, not a discovered subdomain or a guarantee that the AA flag was set. **A/CNAME names** require `NOERROR` plus an `A` or `CNAME` answer; `NOERROR`/NODATA is excluded. pugDNS's internal `successful` counter likewise means “received a DNS response,” so the benchmark parses native JSON rather than mislabeling NXDOMAIN as a valid name.

pugDNS and ZDNS returned the exact same A/CNAME name set at every target and size. MassDNS produced no extra positives, but timeouts reduced its positive recall on the Microsoft runs. No direct-scan client rate limiter was active; authoritative infrastructure and network paths can still drop or shape traffic.

### Benchmark methodology

### Host and tool profiles

| Item | Value |
| :--- | :--- |
| Date | 2026-07-10 |
| Host | AMD Ryzen 7 PRO 8700GE, 8 cores / 16 threads, 61.9 GiB RAM |
| OS / NIC | Linux 6.8.0-124-generic, `enp6s0`, 1 Gbit/s |
| Query path | UDP/IPv4 `A` sent directly to authoritative IPv4 endpoints; MassDNS and pugDNS set RD=0, while ZDNS direct external mode sets RD=1 |
| Retry policy | Initial attempt + maximum 3 configured retries; MassDNS uses a 2-second timeout interval for unanswered queries, pugDNS uses 2 seconds per attempt, and ZDNS retries share a 2-second external-lookup context |
| Rate limits | None active on these direct-scan paths; ZDNS per-IP and per-name limits explicitly `0` (pugDNS authority budgets apply only to iterative mode) |
| Output | Native newline-delimited JSON; MassDNS/ZDNS emit terminal failure records, while pugDNS reports exhausted failures in metrics |
| MassDNS | commit `6bfa47197d78e68b79041d494e280174cb2d6ae1`, `-s 10000 -c 4 -i 2000` |
| pugDNS | 1.0.6, default 4,096 in-flight window, generic XDP |
| ZDNS | 2.1.1, 10,000 lightweight Go workers, no CNAME following |

MassDNS `-c 4` counts one initial attempt plus three retries. pugDNS and ZDNS express the same retry count as `3`. MassDNS `-i 2000` controls the timeout interval for unanswered queries, pugDNS `--retry-timeout 2s` sets its per-attempt wait, and ZDNS direct external lookups share the context established by `--network-timeout 2`; its `--timeout 10` setting applies to iterative/all-nameserver paths rather than this direct external path. The tools use different concurrency and timeout architectures; the benchmark aligns the configured retry count without claiming identical internals.

### Authoritative IPv4 endpoints

The endpoints were discovered immediately before the run with `dig +short NS` followed by `dig +short A`:

```text
google.com
  ns1.google.com  216.239.32.10
  ns2.google.com  216.239.34.10
  ns3.google.com  216.239.36.10
  ns4.google.com  216.239.38.10

microsoft.com
  ns1-39.azure-dns.com  150.171.10.39
  ns2-39.azure-dns.net  150.171.16.39
  ns3-39.azure-dns.org  13.107.222.39
  ns4-39.azure-dns.info 13.107.206.39
```

Rediscover these addresses before reproducing the benchmark.

### Corpus

Labels came from SecLists' [`subdomains-top1million-full.7z`](https://github.com/danielmiessler/SecLists/blob/master/Discovery/DNS/subdomains-top1million-full.7z), downloaded on 2026-07-10. The extracted ranked text had SHA-256 `d4c757cb01ca40fca4724f5aad94032aae086df571b5eeb845aa35b683acafa7`. The frequency prefix was removed; labels were lowercased, DNS-validated, and deduplicated without reordering; and the first 500,000 labels formed the master list. The 10K and 100K files are strict prefixes.

| Corpus | SHA-256 |
| :--- | :--- |
| `google_com_10000.txt` | `c5d5795edeb4eb216b2075f626777bc0f2ae38109fafe7732c7439ad78a89131` |
| `google_com_100000.txt` | `b81bb1aa19cb18f7f80e33b54c1b0d673251f0804cb059f4889f8ee3679caa4f` |
| `google_com_500000.txt` | `aaf4e4fb7e633ea30763f3f494ccc63b56f98c9fa4462a94f3d7e48b67ccd34d` |
| `microsoft_com_10000.txt` | `f01cdf6614a9cf99a356727bb9129b4fc7ac971872f935ce569541a33172b02d` |
| `microsoft_com_100000.txt` | `e4237dd64ec4637ea97254600b07472f4eade638cbdb73249e53fca4d1a6a1f8` |
| `microsoft_com_500000.txt` | `16a76c79e79ef0643a083137ff28d67d0bf160debfd85657ce485dc899b860c0` |

### Commands

```bash
# MassDNS: -c includes the initial attempt.
/usr/bin/time -v target/benchmark-tools/massdns/bin/massdns \
  -r authoritative-ipv4.txt --norecurse \
  -t A -o Je -w massdns.jsonl \
  --status-format json -s 10000 -c 4 -i 2000 \
  domains.txt

# pugDNS: direct-authoritative transport via the recursive packet engine.
sudo env \
  PUGDNS_RECURSIVE_DEDUPE=1 \
  PUGDNS_RECURSIVE_RD=0 \
  PUGDNS_RECURSIVE_EDNS=0 \
  PUGDNS_RECURSIVE_FINAL_RETRY_ROUNDS=0 \
  PUGDNS_XDP_FRAME_COUNT=2048 \
  /usr/bin/time -v target/release/pugdns \
    --interface enp6s0 \
    --domains domains.txt \
    --nameservers authoritative-ipv4.txt \
    --retries 3 --retry-timeout 2s \
    --no-warm-cache \
    --output pugdns.jsonl --output-mode json \
    --metrics-file pugdns-metrics.json \
    --summary json --quiet

# ZDNS: both nameserver rate limits are explicitly disabled.
/usr/bin/time -v target/benchmark-tools/zdns/zdns A \
  --input-file domains.txt \
  --name-servers=@authoritative-ipv4.txt \
  --threads 10000 --retries 3 \
  --network-timeout 2 --timeout 10 \
  --per-ip-ns-rate-limit 0 \
  --per-name-ns-rate-limit 0 \
  --4 --no-follow-cnames \
  --result-verbosity short --quiet \
  --output-file zdns.jsonl \
  --metadata-file zdns-metadata.json
```

Measured binary SHA-256:

```text
6699dea7c0a98934bf5b341418dc5c5639531b16bcc98e10ca389eebe1e04a62  pugdns
b78e6b6063873395a96b75bb3de68b67f18d4dc2ad655b343b928b3985637a4f  massdns
10a68ae00feb7f25cc7e5ddd04784aa1726ab16b519d95b4fd62373957781c26  zdns
```

These are live-network, single-run snapshots—not universal rankings. Routing, anycast site, authoritative policy, record changes, NIC/driver mode, CPU state, and run order can materially change results.

</details>

## Output and metrics

The default output is one JSON object per DNS response:

```json
{"name":"api.example.com.","rcode":0,"rcode_text":"No Error","truncated":false,"answers":["api.example.com. 300 IN A 192.0.2.10"],"authorities":[],"additionals":[],"records":[{"name":"api.example.com.","rtype":"A","ttl":300,"data":"192.0.2.10"}],"ns_records":[]}
```

Important semantics:

- `NOERROR`, `NXDOMAIN`, `SERVFAIL`, and `REFUSED` are DNS outcomes; they are not interchangeable with a valid A-record discovery.
- Names mode writes the requested name for every accepted response unless its RCODE appears in `skip_codes`.
- JSON mode is the right choice when correctness depends on RCODE, record type, CNAME, authority, or additional-section data.
- `metrics.json` reports input/unique/processed/successful/failed counts, failure reasons, TX/RX packets and bytes, queries per name, AF_XDP drops, CPU, peak RSS, context switches, iterative cache/fanout state, and bottleneck diagnostics.

Emit names only and a compact JSON summary:

```bash
sudo ./pugdns \
  --domains domains.txt \
  --nameservers resolvers.txt \
  --output resolved-names.txt \
  --output-mode names \
  --summary json --quiet
```

Generate the full YAML configuration surface:

```bash
./pugdns --generate-config pugdns.yaml
sudo ./pugdns --config pugdns.yaml --domains domains.txt
```

## Install

Prebuilt binaries are published on the [Releases page](https://github.com/c3l3si4n/pugdns/releases/).

Build from source on Debian or Ubuntu:

```bash
git clone https://github.com/c3l3si4n/pugdns.git
cd pugdns

sudo apt install \
  clang llvm libbpf-dev pkg-config \
  linux-headers-"$(uname -r)"

./build.sh
./pugdns --version
```

`build.sh` creates the release build and copies `target/release/pugdns` to the repository root. Building requires Rust 1.95 or newer.

## Requirements and tradeoffs

- Linux, IPv4, UDP, and `A` queries only.
- Root or suitable `CAP_NET_ADMIN` and `CAP_NET_RAW` privileges; BPF/memlock setup may need additional capabilities.
- An interface and driver capable of AF_XDP. Generic XDP is the compatibility default; native driver behavior depends on the NIC and driver.
- pugDNS reserves UDP source ports 61000–65535 and refuses to attach if that window overlaps Linux's configured ephemeral range.
- DNS payloads above 1,500 bytes are not accepted by the XDP receive gate; truncated responses are reported but TCP fallback is not implemented.
- JSON serialization can become the bottleneck when response payloads are large. Names mode is intentionally cheaper.
- Iterative resolution performs more network round trips than one-hop recursive or direct-authoritative transport.
- High-rate traffic can trigger upstream loss or authoritative policy even when the client has no rate limiter.

## Credits

- [aya-rs/aya](https://github.com/aya-rs/aya) — eBPF loading and control.
- [netring](https://crates.io/crates/netring) — AF_XDP support.
- [Hickory DNS](https://github.com/hickory-dns/hickory-dns) — DNS protocol parsing.
- [MassDNS](https://github.com/blechschmidt/massdns) and [ZDNS](https://github.com/zmap/zdns) — benchmark peers and prior work in high-speed DNS measurement.
- [SecLists](https://github.com/danielmiessler/SecLists) — ranked benchmark labels.

Licensed under the [MIT License](LICENSE.md).
