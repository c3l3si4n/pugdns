# pugDNS
![pugDNS](pug.png)

An experimental high-performance DNS query tool built with **AF_XDP** and **eBPF** for extremely fast and accurate bulk DNS lookups. pugDNS uses an eBPF filter to efficiently capture DNS responses directly in the kernel, complementing its high-speed query injection capabilities.

## Overview

pugDNS is designed for security researchers, network administrators, and penetration testers who need to perform DNS reconnaissance at scale. The published binary is now the fast Rust implementation, which uses AF_XDP sockets for packet transmission and eBPF for response capture.

pugDNS will easily saturate your network link, so it's recommended to use this tool on a server with a high-speed internet connection and appropriate network configuration (e.g., ensuring the gateway MAC is correctly resolved or specified).

## Performance

pugDNS is designed to be as fast as possible. It uses AF_XDP sockets to directly inject DNS queries into the network driver (or kernel, depending on mode), bypassing much of the usual network stack. This allows it to send DNS queries and process responses with significantly better throughput and latency than traditional tools.

For profiling and repeatable local benchmarks, see `PERF_NOTES.md`. The
workspace includes an exact 300,000-domain benchmark corpus at
`pugrecon/bench/pugdns_ch_300k_input.txt`; exact 1M+ corpora are also available
under `pugrecon/bench/`.

The following benchmarks were performed on an AX42 Hetzner server (AMD Ryzen™ 7 PRO 8700GE) with a 1Gbit/s port. Benchmarking pugDNS against other popular DNS tools, we observed the following results using a ~20k domain list:

*(Note: Benchmarks are indicative and can vary based on hardware, network conditions, and target nameservers. The original benchmarks were run on slightly different hardware but show the relative performance gains.)*

```bash
Benchmark 1: cat b.txt | dnsx -retry 5 -r resolvers.txt
  Time (mean ± σ):     19.744 s ±  0.086 s    [User: 2.908 s, System: 3.358 s]
  Range (min … max):   19.634 s … 19.876 s    10 runs
 
Benchmark 2: cat b.txt | zdns A --retries 5 --name-servers @resolvers.txt >/dev/null
  Time (mean ± σ):     19.036 s ±  1.214 s    [User: 4.962 s, System: 2.022 s]
  Range (min … max):   17.385 s … 21.283 s    10 runs
 
Benchmark 3: massdns  -r resolvers.txt -s 12000 -c 5  b.txt  >/dev/null
  Time (mean ± σ):      1.299 s ±  0.243 s    [User: 0.036 s, System: 0.137 s]
  Range (min … max):    1.076 s …  1.583 s    10 runs
 
  Warning: Statistical outliers were detected. Consider re-running this benchmark on a quiet system without any interferences from other programs. It might help to use the '--warmup' or '--prepare' options.
 
Benchmark 4: ./pugdns -interface enp6s0 -nameservers resolvers.txt -retries 5 -domains b.txt -retry-timeout 500ms -output /dev/null
  Time (mean ± σ):     776.8 ms ±   7.6 ms    [User: 973.6 ms, System: 603.8 ms]
  Range (min … max):   767.4 ms … 792.5 ms    10 runs
 
Summary
  ./pugdns -interface enp6s0 -nameservers resolvers.txt -retries 5 -domains b.txt -retry-timeout 500ms -output /dev/null ran
    1.67 ± 0.31 times faster than massdns  -r resolvers.txt -s 12000 -c 5  b.txt  >/dev/null
   24.50 ± 1.58 times faster than cat b.txt | zdns A --retries 5 --name-servers @resolvers.txt >/dev/null
   25.42 ± 0.27 times faster than cat b.txt | dnsx -retry 5 -r resolvers.txt
```

Looking into the accuracy and number of responses that came back, we had the following numbers testing with a 19966 domain wordlist:

| Tool    | Accuracy | Number of Responses |
| :------ | :------- | :------------------ |
| pugdns  | 100%     | 19969               |
| massdns | 99.994%  | 19968               |
| zdns    | 100%     | 19969               |
| dnsx    | 99.984%  | 19966               |

## Features & Roadmap

-   [x] High-speed DNS query transmission via AF_XDP raw sockets
-   [x] Asynchronous architecture using dedicated goroutines for packet sending, response handling, and state management.
-   [x] Multi-threaded processing of DNS responses via eBPF and a configurable worker pool (goroutines).
-   [x] Support for multiple nameservers and large domain lists via input files
-   [x] Efficient DNS response capturing using eBPF
-   [x] Automatic query retries for unanswered domains
-   [x] Kernel and user-space drop monitoring for observability
-   [x] Configurable number of workers, retries, and poll timeouts
-   [x] Interactive UI (default) or simple text output for progress
-   [x] Results saved in JSON format
-   [ ] Support for different DNS record types (AAAA, MX, etc.)
-   [ ] IPv6 support
-   [ ] Dynamic rate limiting options

## Usage

```
Usage:
  sudo ./pugdns -domains domains.txt -nameservers resolvers.txt [-interface eth0]

Fast defaults are enabled: iterative AF_XDP root-hint walking, JSON output,
5 retries, 1s retry timeout, and the measured high-throughput Rust defaults.

Common flags:
  -resolve-mode <mode>  recursive or iterative. Iterative uses AF_XDP root-hint walking.
  -iterative-cname <m>  Iterative CNAME handling: stop or chase. Default: stop.
  -domains <file>       Domain list to query, one name per line.
  -domain <name>        Query one domain instead of a file.
  -nameservers <file>   Resolver list, one IPv4 resolver per line.
  -interface <name>     Network interface. Auto-discovered when omitted.
  -xdp-mode <mode>      generic, driver, or auto. Default: generic.
  -doctor               Run setup, input, resolver, AF_XDP, and BPF checks.
  -max-retries <n>      Maximum retries per domain. Default: 5.
  -output <file>        Result file. Default: results.jsonl. Empty disables output.
  -output-mode <mode>   json or names. Default: json.
  -metrics-file <file>  Write JSON runtime metrics and throughput counters.
  -summary <mode>       text, json, or none. Default: text.
  -progress <mode>      auto, plain, or none. Default: auto.
  -config <file>        Load YAML or JSON config.
  -quiet                Suppress progress and routine logs.
  --version             Show version information.
  --generate-config <file>
                        Write a complete YAML config with advanced tuning fields.
```

Advanced tuning fields remain available through YAML or JSON config files. Use
`./pugdns --generate-config config.yaml` to start from the current defaults.

**Example Usage:**

```bash
# Query domains using the benchmarked fast defaults.
sudo ./pugdns -interface eth0 -domains domains.txt -nameservers resolvers.txt

# Capture runtime metrics while using the same defaults.
sudo ./pugdns -interface eth0 -domains domains.txt -nameservers resolvers.txt -metrics-file metrics.json

# Validate the environment before sending traffic.
sudo ./pugdns -doctor -interface eth0 -domains domains.txt -nameservers resolvers.txt

# Emit only a compact machine-readable final summary.
sudo ./pugdns -interface eth0 -domains domains.txt -nameservers resolvers.txt -quiet -summary json

# Resolve iteratively from root hints without a public resolver list.
sudo ./pugdns -resolve-mode iterative -interface eth0 -domains domains.txt -output results.jsonl -metrics-file metrics.json
```
*(Note: Running with `sudo` or appropriate capabilities (`CAP_NET_ADMIN`, `CAP_NET_RAW`, potentially `CAP_SYS_ADMIN` for memlock/BPF) is typically required for AF_XDP and eBPF operations.)*

Iterative mode uses the AF_XDP/eBPF engine for UDP authority queries and ignores
configured resolver lists. It walks root/TLD/authoritative delegations directly,
caches zone cuts and NS addresses, parses referrals and in-bailiwick glue, uses
scored bounded authority fanout for each known zone cut, resolves no-glue NS
addresses in parallel, batches AF_XDP authority fanout with a shared response
channel, tracks sharded per-authority RTT/failure state, spreads equal-score
authority ties by query name, and stops at CNAME answers by default before
writing the same JSONL output format as recursive mode. Use `-iterative-cname
chase` when the benchmark or workflow needs full CNAME target resolution. The
iterative authority timeout defaults to `250ms`. Iterative tuning fields such
as authority fanout, hedge delay, referral thresholds, and timing attribution
are intentionally config-file settings instead of top-level CLI flags.

## Installing

If you don’t want to build pugdns from source and just want to test it out, simply download the pre-compiled binary from our [Releases page](https://github.com/c3l3si4n/pugdns/releases/). It will be easier and faster.


## Building from source
If you really want to build from source, here's a rough guide on how to do so:

1.  **Clone the repository:**
    ```bash
    git clone https://github.com/c3l3si4n/pugdns
    cd pugdns
    ```
2.  **Install Dependencies:** Ensure you have Rust (>= 1.95) and Clang/LLVM (for eBPF compilation) installed. You may also need kernel headers (`linux-headers-$(uname -r)` on Debian/Ubuntu).
    ```
    sudo apt install linux-headers-$(uname -r) llvm libbpf-dev clang pkg-config
    ```
3.  **Build:**
    ```bash
    ./build.sh
    ```
    This builds `pugdns-rs` in release mode and copies the Rust binary to `./pugdns`.
4.  **Run:**
    ```bash
    sudo ./pugdns [flags...]
    ```

## Credits

-   [aya-rs/aya](https://github.com/aya-rs/aya) - eBPF library used for loading and interacting with BPF programs.
-   [netring](https://crates.io/crates/netring) - AF_XDP socket support for Rust.
-   [hickory-dns](https://github.com/hickory-dns/hickory-dns) - DNS protocol parsing and message handling.

---

Feel free to open issues for bugs, feature requests, or questions! Contributions are welcome.
