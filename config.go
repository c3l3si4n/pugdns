package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config represents the application configuration
type Config struct {
	// Network settings
	NIC           string   `yaml:"interface" json:"interface"`
	QueueID       int      `yaml:"queue_id" json:"queue_id"`
	SrcMAC        string   `yaml:"src_mac" json:"src_mac"`
	DstMAC        string   `yaml:"dst_mac" json:"dst_mac"`
	SrcIP         string   `yaml:"src_ip" json:"src_ip"`
	Nameservers   []string `yaml:"nameservers" json:"nameservers"`
	XDPMode       string   `yaml:"xdp_mode" json:"xdp_mode"`
	nameserverIPs [][4]byte

	// Query settings
	DomainName                        string        `yaml:"domain" json:"domain"`
	ResolveMode                       string        `yaml:"resolve_mode" json:"resolve_mode"`
	RetryTimeout                      time.Duration `yaml:"retry_timeout" json:"retry_timeout"`
	Retries                           int           `yaml:"retries" json:"retries"`
	IterativeWorkers                  int           `yaml:"iterative_workers" json:"iterative_workers"`
	IterativeTimeout                  time.Duration `yaml:"iterative_timeout" json:"iterative_timeout"`
	IterativeMaxDepth                 int           `yaml:"iterative_max_depth" json:"iterative_max_depth"`
	IterativeQnameMinimize            bool          `yaml:"iterative_qname_minimize" json:"iterative_qname_minimize"`
	IterativeCNAMEMode                string        `yaml:"iterative_cname" json:"iterative_cname"`
	IterativeAuthorityFanout          int           `yaml:"iterative_authority_fanout" json:"iterative_authority_fanout"`
	IterativeHedgeDelay               time.Duration `yaml:"iterative_hedge_delay" json:"iterative_hedge_delay"`
	IterativeZoneRTT                  bool          `yaml:"iterative_zone_rtt" json:"iterative_zone_rtt"`
	IterativeReferralImmediateServers int           `yaml:"iterative_referral_immediate_servers" json:"iterative_referral_immediate_servers"`

	// Performance settings
	MaxBatchSize          int           `yaml:"max_batch_size" json:"max_batch_size"`
	InFlightLimit         int           `yaml:"inflight_limit" json:"inflight_limit"`
	PollTimeoutMs         int           `yaml:"poll_timeout_ms" json:"poll_timeout_ms"`
	TxBatchAdaptive       bool          `yaml:"tx_batch_adaptive" json:"tx_batch_adaptive"`
	TxBatchMin            int           `yaml:"tx_batch_min" json:"tx_batch_min"`
	TxBatchStart          int           `yaml:"tx_batch_start" json:"tx_batch_start"`
	TxBatchMax            int           `yaml:"tx_batch_max" json:"tx_batch_max"`
	TxCoalesceDuration    time.Duration `yaml:"tx_coalesce_duration" json:"tx_coalesce_duration"`
	TxCoalesceMin         int           `yaml:"tx_coalesce_min" json:"tx_coalesce_min"`
	AdaptiveTraffic       bool          `yaml:"adaptive_traffic" json:"adaptive_traffic"`
	AdaptiveMinInFlight   int           `yaml:"adaptive_min_inflight" json:"adaptive_min_inflight"`
	AdaptiveStartInFlight int           `yaml:"adaptive_start_inflight" json:"adaptive_start_inflight"`
	AdaptiveMaxInFlight   int           `yaml:"adaptive_max_inflight" json:"adaptive_max_inflight"`
	AdaptiveIncreaseStep  int           `yaml:"adaptive_increase_step" json:"adaptive_increase_step"`
	AdaptiveDecrease      float64       `yaml:"adaptive_decrease" json:"adaptive_decrease"`
	AdaptiveInterval      time.Duration `yaml:"adaptive_interval" json:"adaptive_interval"`
	AdaptiveQueueHigh     float64       `yaml:"adaptive_queue_high" json:"adaptive_queue_high"`
	AdaptiveRetryHigh     float64       `yaml:"adaptive_retry_high" json:"adaptive_retry_high"`
	AdaptiveAnswerLow     float64       `yaml:"adaptive_answer_low" json:"adaptive_answer_low"`
	AdaptiveGoal          string        `yaml:"adaptive_goal" json:"adaptive_goal"`
	AdaptiveEwmaAlpha     float64       `yaml:"adaptive_ewma_alpha" json:"adaptive_ewma_alpha"`
	AdaptiveTraceFile     string        `yaml:"adaptive_trace_file" json:"adaptive_trace_file"`
	AdaptiveUsefulScoring bool          `yaml:"adaptive_useful_scoring" json:"adaptive_useful_scoring"`
	AdaptiveRetryBudget   bool          `yaml:"adaptive_retry_budget" json:"adaptive_retry_budget"`
	AdaptiveResolverUCB   bool          `yaml:"adaptive_resolver_ucb" json:"adaptive_resolver_ucb"`
	AdaptiveDynamicRetry  bool          `yaml:"adaptive_dynamic_retry" json:"adaptive_dynamic_retry"`
	AdaptiveRetryVariance bool          `yaml:"adaptive_retry_variance" json:"adaptive_retry_variance"`
	AdaptiveMinRetry      time.Duration `yaml:"adaptive_min_retry" json:"adaptive_min_retry"`
	AdaptiveMaxRetry      time.Duration `yaml:"adaptive_max_retry" json:"adaptive_max_retry"`
	AdaptiveRetryRttScale float64       `yaml:"adaptive_retry_rtt_scale" json:"adaptive_retry_rtt_scale"`

	// Output settings
	OutputFile  string `yaml:"output_file" json:"output_file"`
	OutputMode  string `yaml:"output_mode" json:"output_mode"`
	MetricsFile string `yaml:"metrics_file" json:"metrics_file"`
	CodesToSkip []int  `yaml:"skip_codes" json:"skip_codes"`

	// Display settings
	Verbose       bool   `yaml:"verbose" json:"verbose"`
	StatsInterval string `yaml:"stats_interval" json:"stats_interval"`
	Quiet         bool   `yaml:"quiet" json:"quiet"`
	ProgressMode  string `yaml:"progress" json:"progress"`
	SummaryMode   string `yaml:"summary" json:"summary"`
	ColorMode     string `yaml:"color" json:"color"`
	PerfTimings   bool   `yaml:"perf_timings" json:"perf_timings"`

	// Advanced settings
	DryRun bool `yaml:"dry_run" json:"dry_run"`
}

// DefaultConfig returns the default configuration
func DefaultConfig() *Config {
	return &Config{
		NIC:                               "", // Leave empty to auto-discover
		QueueID:                           0,
		Nameservers:                       []string{"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"},
		XDPMode:                           "generic",
		ResolveMode:                       "recursive",
		RetryTimeout:                      1 * time.Second,
		Retries:                           5,
		IterativeWorkers:                  32768,
		IterativeTimeout:                  250 * time.Millisecond,
		IterativeMaxDepth:                 32,
		IterativeQnameMinimize:            false,
		IterativeCNAMEMode:                "stop",
		IterativeAuthorityFanout:          3,
		IterativeHedgeDelay:               0,
		IterativeZoneRTT:                  false,
		IterativeReferralImmediateServers: 0,
		MaxBatchSize:                      524288,
		InFlightLimit:                     0,
		PollTimeoutMs:                     1,
		TxBatchAdaptive:                   true,
		TxBatchMin:                        16,
		TxBatchStart:                      0,
		TxBatchMax:                        0,
		TxCoalesceDuration:                0,
		TxCoalesceMin:                     32,
		AdaptiveTraffic:                   true,
		AdaptiveMinInFlight:               8192,
		AdaptiveStartInFlight:             0,
		AdaptiveMaxInFlight:               0,
		AdaptiveIncreaseStep:              8192,
		AdaptiveDecrease:                  0.70,
		AdaptiveInterval:                  50 * time.Millisecond,
		AdaptiveQueueHigh:                 0.85,
		AdaptiveRetryHigh:                 0.80,
		AdaptiveAnswerLow:                 0.25,
		AdaptiveGoal:                      "throughput",
		AdaptiveEwmaAlpha:                 0.35,
		AdaptiveTraceFile:                 "",
		AdaptiveUsefulScoring:             true,
		AdaptiveRetryBudget:               true,
		AdaptiveResolverUCB:               true,
		AdaptiveDynamicRetry:              true,
		AdaptiveRetryVariance:             true,
		AdaptiveMinRetry:                  250 * time.Millisecond,
		AdaptiveMaxRetry:                  0,
		AdaptiveRetryRttScale:             1.75,
		OutputFile:                        "results.jsonl",
		OutputMode:                        "json",
		MetricsFile:                       "",
		CodesToSkip:                       []int{},
		Verbose:                           false,
		StatsInterval:                     "500ms",
		ProgressMode:                      "auto",
		SummaryMode:                       "text",
		ColorMode:                         "auto",
		PerfTimings:                       false,
	}
}

// LoadConfigFile loads configuration from a YAML or JSON file
func LoadConfigFile(filename string) (*Config, error) {
	config := DefaultConfig()

	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("reading config file: %w", err)
	}

	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".yaml", ".yml":
		err = yaml.Unmarshal(data, config)
	case ".json":
		err = json.Unmarshal(data, config)
	default:
		// Try YAML first, then JSON
		err = yaml.Unmarshal(data, config)
		if err != nil {
			err = json.Unmarshal(data, config)
		}
	}

	if err != nil {
		return nil, fmt.Errorf("parsing config file: %w", err)
	}

	return config, nil
}

// SaveConfigFile saves the current configuration to a file
func (c *Config) SaveConfigFile(filename string) error {
	var data []byte
	var err error

	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".yaml", ".yml":
		data, err = yaml.Marshal(c)
	case ".json":
		data, err = json.MarshalIndent(c, "", "  ")
	default:
		// Default to YAML
		data, err = yaml.Marshal(c)
	}

	if err != nil {
		return fmt.Errorf("marshaling config: %w", err)
	}

	return os.WriteFile(filename, data, 0644)
}

// Validate checks if the configuration is valid
func (c *Config) Validate() error {
	if c.ResolveMode == "" {
		c.ResolveMode = "recursive"
	}
	switch c.ResolveMode {
	case "recursive", "iterative":
	default:
		return fmt.Errorf("resolve mode must be recursive or iterative")
	}

	if c.NIC == "" {
		return fmt.Errorf("network interface cannot be empty")
	}
	c.XDPMode = strings.ToLower(strings.TrimSpace(c.XDPMode))
	if c.XDPMode == "" {
		c.XDPMode = "auto"
	}
	switch c.XDPMode {
	case "auto", "driver", "generic":
	default:
		return fmt.Errorf("xdp mode must be auto, driver, or generic")
	}

	if c.MaxBatchSize <= 0 {
		return fmt.Errorf("max batch size must be positive")
	}
	if c.InFlightLimit <= 0 {
		c.InFlightLimit = c.MaxBatchSize
	}
	if c.InFlightLimit <= 0 {
		return fmt.Errorf("in-flight limit must be positive")
	}

	if c.PollTimeoutMs < 0 {
		return fmt.Errorf("poll timeout cannot be negative")
	}
	if c.TxBatchMin <= 0 {
		c.TxBatchMin = 16
	}
	if c.TxBatchStart < 0 {
		return fmt.Errorf("TX batch start cannot be negative")
	}
	if c.TxBatchMax < 0 {
		return fmt.Errorf("TX batch max cannot be negative")
	}
	if c.TxBatchMax > 0 && c.TxBatchMin > c.TxBatchMax {
		c.TxBatchMin = c.TxBatchMax
	}
	if c.TxCoalesceDuration < 0 {
		return fmt.Errorf("TX coalesce duration cannot be negative")
	}
	if c.TxCoalesceMin < 0 {
		return fmt.Errorf("TX coalesce minimum cannot be negative")
	}
	if c.TxCoalesceDuration > 0 && c.TxCoalesceMin <= 0 {
		c.TxCoalesceMin = 32
	}
	if c.IterativeReferralImmediateServers < 0 {
		return fmt.Errorf("iterative referral immediate servers cannot be negative")
	}
	if c.IterativeAuthorityFanout < 0 {
		return fmt.Errorf("iterative authority fanout cannot be negative")
	}
	if c.IterativeHedgeDelay < 0 {
		return fmt.Errorf("iterative hedge delay cannot be negative")
	}
	if c.TxBatchStart > 0 {
		if c.TxBatchStart < c.TxBatchMin {
			c.TxBatchStart = c.TxBatchMin
		}
		if c.TxBatchMax > 0 && c.TxBatchStart > c.TxBatchMax {
			c.TxBatchStart = c.TxBatchMax
		}
	}
	if c.AdaptiveInterval <= 0 {
		c.AdaptiveInterval = 50 * time.Millisecond
	}
	if c.AdaptiveMinInFlight <= 0 {
		c.AdaptiveMinInFlight = 8192
		if c.AdaptiveMinInFlight > c.InFlightLimit {
			c.AdaptiveMinInFlight = c.InFlightLimit
		}
	}
	if c.AdaptiveMaxInFlight <= 0 {
		c.AdaptiveMaxInFlight = c.InFlightLimit
	}
	if c.AdaptiveMinInFlight > c.AdaptiveMaxInFlight {
		c.AdaptiveMinInFlight = c.AdaptiveMaxInFlight
	}
	if c.AdaptiveStartInFlight < 0 {
		return fmt.Errorf("adaptive start in-flight cannot be negative")
	}
	if c.AdaptiveStartInFlight > 0 {
		if c.AdaptiveStartInFlight < c.AdaptiveMinInFlight {
			c.AdaptiveStartInFlight = c.AdaptiveMinInFlight
		}
		if c.AdaptiveStartInFlight > c.AdaptiveMaxInFlight {
			c.AdaptiveStartInFlight = c.AdaptiveMaxInFlight
		}
	}
	if c.AdaptiveIncreaseStep <= 0 {
		c.AdaptiveIncreaseStep = c.AdaptiveMinInFlight
	}
	if c.AdaptiveDecrease <= 0 || c.AdaptiveDecrease >= 1 {
		return fmt.Errorf("adaptive decrease factor must be greater than 0 and less than 1")
	}
	if c.AdaptiveQueueHigh <= 0 || c.AdaptiveQueueHigh > 1 {
		return fmt.Errorf("adaptive queue high watermark must be in the range (0, 1]")
	}
	if c.AdaptiveRetryHigh <= 0 {
		return fmt.Errorf("adaptive retry high ratio must be positive")
	}
	if c.AdaptiveAnswerLow < 0 || c.AdaptiveAnswerLow > 1 {
		return fmt.Errorf("adaptive answer low ratio must be in the range [0, 1]")
	}
	if c.AdaptiveGoal == "" {
		c.AdaptiveGoal = "throughput"
	}
	switch c.AdaptiveGoal {
	case "throughput", "balanced", "yield":
	default:
		return fmt.Errorf("adaptive goal must be throughput, balanced, or yield")
	}
	if c.AdaptiveEwmaAlpha <= 0 || c.AdaptiveEwmaAlpha > 1 {
		return fmt.Errorf("adaptive EWMA alpha must be in the range (0, 1]")
	}
	if c.AdaptiveMinRetry <= 0 {
		c.AdaptiveMinRetry = 250 * time.Millisecond
	}
	if c.AdaptiveMaxRetry <= 0 {
		c.AdaptiveMaxRetry = c.RetryTimeout
	}
	if c.AdaptiveMaxRetry < c.AdaptiveMinRetry {
		c.AdaptiveMaxRetry = c.AdaptiveMinRetry
	}
	if c.AdaptiveRetryRttScale <= 0 {
		return fmt.Errorf("adaptive retry RTT scale must be positive")
	}

	if c.Retries < 0 {
		return fmt.Errorf("retries cannot be negative")
	}
	if c.IterativeWorkers <= 0 {
		c.IterativeWorkers = 32768
	}
	if c.IterativeTimeout <= 0 {
		c.IterativeTimeout = 250 * time.Millisecond
	}
	if c.IterativeMaxDepth <= 0 {
		c.IterativeMaxDepth = 32
	}
	c.IterativeCNAMEMode = strings.ToLower(strings.TrimSpace(c.IterativeCNAMEMode))
	if c.IterativeCNAMEMode == "" {
		c.IterativeCNAMEMode = "stop"
	}
	switch c.IterativeCNAMEMode {
	case "stop", "chase":
	default:
		return fmt.Errorf("iterative CNAME mode must be stop or chase")
	}

	if len(c.Nameservers) == 0 && c.ResolveMode != "iterative" {
		return fmt.Errorf("at least one nameserver must be specified")
	}
	if c.OutputMode == "" {
		c.OutputMode = "json"
	}
	switch c.OutputMode {
	case "json", "names":
	default:
		return fmt.Errorf("output mode must be either json or names")
	}
	if c.ProgressMode == "" {
		c.ProgressMode = "auto"
	}
	switch c.ProgressMode {
	case "auto", "plain", "none":
	default:
		return fmt.Errorf("progress must be auto, plain, or none")
	}
	if c.SummaryMode == "" {
		c.SummaryMode = "text"
	}
	switch c.SummaryMode {
	case "text", "json", "none":
	default:
		return fmt.Errorf("summary must be text, json, or none")
	}
	if c.ColorMode == "" {
		c.ColorMode = "auto"
	}
	switch c.ColorMode {
	case "auto", "always", "never":
	default:
		return fmt.Errorf("color must be auto, always, or never")
	}

	if c.ResolveMode != "iterative" {
		// Validate nameserver IPs
		for _, ns := range c.Nameservers {
			if !isValidIP(ns) {
				return fmt.Errorf("invalid nameserver IP: %s", ns)
			}
		}
	}

	return nil
}

func (c *Config) prepareNameservers() error {
	ips := make([][4]byte, 0, len(c.Nameservers))
	clean := make([]string, 0, len(c.Nameservers))
	seen := make(map[[4]byte]struct{}, len(c.Nameservers))

	for _, raw := range c.Nameservers {
		ns := normalizeNameserver(raw)
		if ns == "" {
			continue
		}

		addrPort, err := netip.ParseAddrPort(ns)
		var addr netip.Addr
		if err == nil {
			addr = addrPort.Addr()
		} else {
			addr, err = netip.ParseAddr(ns)
			if err != nil {
				return fmt.Errorf("invalid nameserver IP: %s", raw)
			}
		}
		if !addr.Is4() {
			return fmt.Errorf("nameserver must be IPv4 for AF_XDP packet generation: %s", raw)
		}

		ip4 := addr.As4()
		if _, ok := seen[ip4]; ok {
			continue
		}
		seen[ip4] = struct{}{}
		ips = append(ips, ip4)
		clean = append(clean, addr.String())
	}

	if len(ips) == 0 {
		return fmt.Errorf("at least one valid IPv4 nameserver must be specified")
	}

	c.Nameservers = clean
	c.nameserverIPs = ips
	return nil
}

func normalizeNameserver(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.HasPrefix(value, "#") {
		return ""
	}
	if hashIndex := strings.IndexByte(value, '#'); hashIndex >= 0 {
		value = strings.TrimSpace(value[:hashIndex])
	}
	return value
}

// isValidIP checks if a string is a valid IP address
func isValidIP(ip string) bool {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return false
	}

	for _, part := range parts {
		if part == "" {
			return false
		}
		num := 0
		for _, ch := range part {
			if ch < '0' || ch > '9' {
				return false
			}
			num = num*10 + int(ch-'0')
			if num > 255 {
				return false
			}
		}
	}
	return true
}

// GenerateExampleConfig creates an example configuration file
func GenerateExampleConfig(filename string) error {
	example := &Config{
		NIC:                               "", // Leave empty to auto-discover
		QueueID:                           0,
		SrcMAC:                            "",
		DstMAC:                            "",
		SrcIP:                             "",
		Nameservers:                       []string{"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1"},
		XDPMode:                           "generic",
		ResolveMode:                       "recursive",
		RetryTimeout:                      1 * time.Second,
		Retries:                           5,
		IterativeWorkers:                  32768,
		IterativeTimeout:                  250 * time.Millisecond,
		IterativeMaxDepth:                 32,
		IterativeQnameMinimize:            false,
		IterativeCNAMEMode:                "stop",
		IterativeAuthorityFanout:          3,
		IterativeHedgeDelay:               0,
		IterativeZoneRTT:                  false,
		IterativeReferralImmediateServers: 0,
		MaxBatchSize:                      524288,
		InFlightLimit:                     0,
		PollTimeoutMs:                     1,
		TxBatchAdaptive:                   true,
		TxBatchMin:                        16,
		TxBatchStart:                      0,
		TxBatchMax:                        0,
		TxCoalesceDuration:                0,
		TxCoalesceMin:                     32,
		AdaptiveTraffic:                   true,
		AdaptiveMinInFlight:               8192,
		AdaptiveStartInFlight:             0,
		AdaptiveMaxInFlight:               0,
		AdaptiveIncreaseStep:              8192,
		AdaptiveDecrease:                  0.70,
		AdaptiveInterval:                  50 * time.Millisecond,
		AdaptiveQueueHigh:                 0.85,
		AdaptiveRetryHigh:                 0.80,
		AdaptiveAnswerLow:                 0.25,
		AdaptiveGoal:                      "throughput",
		AdaptiveEwmaAlpha:                 0.35,
		AdaptiveTraceFile:                 "",
		AdaptiveUsefulScoring:             true,
		AdaptiveRetryBudget:               true,
		AdaptiveResolverUCB:               true,
		AdaptiveDynamicRetry:              true,
		AdaptiveRetryVariance:             true,
		AdaptiveMinRetry:                  250 * time.Millisecond,
		AdaptiveMaxRetry:                  0,
		AdaptiveRetryRttScale:             1.75,
		OutputFile:                        "results.jsonl",
		OutputMode:                        "json",
		MetricsFile:                       "metrics.json",
		CodesToSkip:                       []int{2, 5}, // SERVFAIL, REFUSED
		Verbose:                           false,
		StatsInterval:                     "500ms",
		ProgressMode:                      "auto",
		SummaryMode:                       "text",
		ColorMode:                         "auto",
		PerfTimings:                       false,
	}

	return example.SaveConfigFile(filename)
}
