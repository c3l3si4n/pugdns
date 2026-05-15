package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/miekg/dns"
	"github.com/slavc/xdp"
	"github.com/vishvananda/netlink"
)

const (
	doctorPass = "PASS"
	doctorWarn = "WARN"
	doctorFail = "FAIL"
	doctorSkip = "SKIP"
)

type doctorCheck struct {
	Name   string
	Status string
	Detail string
}

type domainFileAnalysis struct {
	Count        int
	Duplicates   int
	InvalidCount int
	Samples      []string
}

func runDoctor(config *Config, domainsFile string) int {
	checks := make([]doctorCheck, 0, 16)
	add := func(name string, status string, detail string, args ...any) {
		if len(args) > 0 {
			detail = fmt.Sprintf(detail, args...)
		}
		checks = append(checks, doctorCheck{Name: name, Status: status, Detail: detail})
	}

	if os.Geteuid() == 0 {
		add("privileges", doctorPass, "running as root")
	} else {
		add("privileges", doctorFail, "AF_XDP/eBPF requires root or equivalent capabilities")
	}

	if caps, ok := effectiveCapabilities(); ok {
		missing := missingCapabilities(caps)
		if len(missing) == 0 {
			add("capabilities", doctorPass, "CAP_NET_ADMIN, CAP_NET_RAW, and CAP_SYS_ADMIN are effective")
		} else {
			add("capabilities", doctorFail, "missing effective capabilities: %s", strings.Join(missing, ", "))
		}
	} else {
		add("capabilities", doctorWarn, "could not read /proc/self/status CapEff")
	}

	link, err := netlink.LinkByName(config.NIC)
	if err != nil {
		add("interface", doctorFail, "interface %s not found: %v", config.NIC, err)
	} else {
		add("interface", doctorPass, "%s exists, index=%d", config.NIC, link.Attrs().Index)

		addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
		switch {
		case config.SrcIP != "":
			if net.ParseIP(config.SrcIP).To4() == nil {
				add("source-ip", doctorFail, "%s is not a valid IPv4 address", config.SrcIP)
			} else {
				add("source-ip", doctorPass, "using configured IPv4 %s", config.SrcIP)
			}
		case err != nil:
			add("source-ip", doctorFail, "could not list IPv4 addresses: %v", err)
		case len(addrs) == 0:
			add("source-ip", doctorFail, "interface has no IPv4 address")
		default:
			add("source-ip", doctorPass, "will use %s", addrs[0].IP.String())
		}

		if _, _, err := ResolveMACAddresses(config, link); err != nil {
			add("mac-resolution", doctorWarn, "MAC resolution issue: %v", err)
		} else {
			add("mac-resolution", doctorPass, "source and destination MACs are available")
		}

		if os.Geteuid() == 0 {
			if err := checkAFXDPSocket(link, config.QueueID); err != nil {
				add("af-xdp-socket", doctorFail, "socket creation failed: %v", err)
			} else {
				add("af-xdp-socket", doctorPass, "socket can be created on queue %d", config.QueueID)
			}

			mode, err := checkBPFLoadAndAttach(config, link)
			if err != nil {
				add("bpf-load-attach", doctorFail, "BPF load/attach failed: %v", err)
			} else {
				add("bpf-load-attach", doctorPass, "BPF program loads and attaches in %s XDP mode", mode)
			}
		} else {
			add("af-xdp-socket", doctorSkip, "requires root")
			add("bpf-load-attach", doctorSkip, "requires root")
		}
	}

	if config.ResolveMode == "iterative" {
		add("root-hints", doctorPass, "%d built-in IPv4 root hints available", len(rootHintsIPv4))
		add("resolvers", doctorSkip, "iterative mode walks delegations directly and ignores resolver lists")
	} else if len(config.Nameservers) == 0 {
		add("resolvers", doctorFail, "no resolvers configured")
	} else {
		add("resolvers", doctorPass, "%d unique IPv4 resolvers configured", len(config.Nameservers))
		status, detail := resolverProbeStatus(config.Nameservers)
		add("resolver-probe", status, detail)
	}

	if domainsFile != "" {
		analysis, err := analyzeDomainFile(domainsFile)
		if err != nil {
			add("domain-file", doctorFail, "%v", err)
		} else {
			status := doctorPass
			if analysis.InvalidCount > 0 {
				status = doctorWarn
			}
			detail := fmt.Sprintf("%d non-empty lines, %d duplicates, %d invalid", analysis.Count, analysis.Duplicates, analysis.InvalidCount)
			if len(analysis.Samples) > 0 {
				detail += "; samples: " + strings.Join(analysis.Samples, ", ")
			}
			add("domain-file", status, detail)
			add("resource-estimate", doctorPass, "rough memory %.1f MB, output %.1f MB", float64(analysis.Count*160)/1_000_000, float64(analysis.Count*350)/1_000_000)
		}
	} else if config.DomainName != "" {
		if err := validateDomainForWire(config.DomainName); err != nil {
			add("single-domain", doctorFail, "%v", err)
		} else {
			add("single-domain", doctorPass, "%s is valid", config.DomainName)
		}
	} else {
		add("domain-input", doctorFail, "provide -domains or -domain")
	}

	checkOutputPath(config.OutputFile, "output", add)
	checkOutputPath(config.MetricsFile, "metrics", add)

	failed := false
	fmt.Fprintln(os.Stderr, "pugdns doctor")
	for _, check := range checks {
		if check.Status == doctorFail {
			failed = true
		}
		fmt.Fprintf(os.Stderr, "[%-4s] %-18s %s\n", check.Status, check.Name, check.Detail)
	}
	if failed {
		return 1
	}
	return 0
}

func effectiveCapabilities() (uint64, bool) {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return 0, false
		}
		caps, err := strconv.ParseUint(fields[1], 16, 64)
		return caps, err == nil
	}
	return 0, false
}

func missingCapabilities(caps uint64) []string {
	required := []struct {
		bit  uint
		name string
	}{
		{12, "CAP_NET_ADMIN"},
		{13, "CAP_NET_RAW"},
		{21, "CAP_SYS_ADMIN"},
	}
	missing := make([]string, 0, len(required))
	for _, cap := range required {
		if caps&(1<<cap.bit) == 0 {
			missing = append(missing, cap.name)
		}
	}
	return missing
}

func checkAFXDPSocket(link netlink.Link, queueID int) error {
	socket, err := xdp.NewSocket(link.Attrs().Index, queueID, defaultXDPSocketOptions())
	if err != nil {
		return err
	}
	socket.Close()
	return nil
}

func checkBPFLoadAndAttach(config *Config, netdev netlink.Link) (string, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return "", err
	}

	var objs pugdnsObjects
	if err := loadPugdnsObjects(&objs, nil); err != nil {
		return "", err
	}
	defer objs.Close()

	attached, mode, err := attachXDPProgram(config, netdev.Attrs().Index, objs.DumpDnsPackets)
	if err != nil {
		return "", err
	}
	return mode, attached.Close()
}

func resolverProbeStatus(resolvers []string) (string, string) {
	limit := len(resolvers)
	if limit > 32 {
		limit = 32
	}
	var answered, refused, timeout, failed int
	results := make(chan string, limit)
	sem := make(chan struct{}, 16)
	for i := 0; i < limit; i++ {
		ns := resolvers[i]
		go func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			results <- probeResolver(ns)
		}()
	}
	for i := 0; i < limit; i++ {
		switch <-results {
		case "answered":
			answered++
		case "timeout":
			timeout++
		case "refused":
			refused++
		default:
			failed++
		}
	}
	status := doctorPass
	if answered == 0 {
		status = doctorWarn
	}
	return status, fmt.Sprintf("sampled %d: answered=%d refused=%d timeout=%d error=%d", limit, answered, refused, timeout, failed)
}

func probeResolver(ns string) string {
	client := &dns.Client{Net: "udp", Timeout: 1200 * time.Millisecond}
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.RecursionDesired = true
	_, _, err := client.Exchange(msg, net.JoinHostPort(ns, "53"))
	if err == nil {
		return "answered"
	}
	errText := strings.ToLower(err.Error())
	if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
		return "timeout"
	}
	if strings.Contains(errText, "timeout") {
		return "timeout"
	}
	if strings.Contains(errText, "refused") {
		return "refused"
	}
	return "error"
}

func analyzeDomainFile(path string) (domainFileAnalysis, error) {
	file, err := os.Open(path)
	if err != nil {
		return domainFileAnalysis{}, fmt.Errorf("cannot open %s: %w", path, err)
	}
	defer file.Close()

	seen := make(map[string]struct{})
	analysis := domainFileAnalysis{Samples: make([]string, 0, 3)}
	scanner := bufio.NewScanner(file)
	const maxCapacity = 1024 * 1024
	scanner.Buffer(make([]byte, 64*1024), maxCapacity)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		analysis.Count++
		key := strings.ToLower(line)
		if _, ok := seen[key]; ok {
			analysis.Duplicates++
		} else {
			seen[key] = struct{}{}
		}
		if err := validateDomainForWire(line); err != nil {
			analysis.InvalidCount++
			if len(analysis.Samples) < cap(analysis.Samples) {
				analysis.Samples = append(analysis.Samples, line)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return domainFileAnalysis{}, err
	}
	if analysis.Count == 0 {
		return domainFileAnalysis{}, fmt.Errorf("%s has no non-empty domain lines", path)
	}
	return analysis, nil
}

func validateDomainForWire(domain string) error {
	fqdn := strings.TrimSpace(domain)
	if fqdn == "" {
		return fmt.Errorf("domain is empty")
	}
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	scratch := make([]byte, len(fqdn)+2)
	_, err := writeDNSName(scratch, 0, fqdn)
	return err
}

func checkOutputPath(path string, label string, add func(string, string, string, ...any)) {
	if path == "" || path == "/dev/null" {
		add(label+"-path", doctorPass, "disabled or /dev/null")
		return
	}
	dir := filepath.Dir(path)
	info, err := os.Stat(dir)
	if err != nil {
		add(label+"-path", doctorFail, "directory %s is not accessible: %v", dir, err)
		return
	}
	if !info.IsDir() {
		add(label+"-path", doctorFail, "%s is not a directory", dir)
		return
	}
	if info.Mode().Perm()&0o222 == 0 && os.Geteuid() != 0 {
		add(label+"-path", doctorWarn, "directory %s may not be writable", dir)
		return
	}
	add(label+"-path", doctorPass, "directory %s is available", dir)
}
