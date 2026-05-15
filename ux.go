package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/fatih/color"
)

func executableName() string {
	name := filepath.Base(os.Args[0])
	if strings.Contains(name, "pugdns") {
		return "pugdns"
	}
	return name
}

func isTerminalFile(file *os.File) bool {
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func configureColorMode(mode string) {
	switch mode {
	case "always":
		color.NoColor = false
	case "never":
		color.NoColor = true
	default:
		color.NoColor = os.Getenv("NO_COLOR") != "" || !isTerminalFile(os.Stderr)
	}
}

func effectiveProgressMode(config *Config) string {
	if config.Quiet || config.ProgressMode == "none" {
		return "none"
	}
	if config.ProgressMode == "plain" {
		return "plain"
	}
	if isTerminalFile(os.Stderr) {
		return "tty"
	}
	return "plain"
}

func printFlagGroup(w io.Writer, title string, names ...string) {
	fmt.Fprintf(w, "\n%s:\n", title)
	for _, name := range names {
		f := flag.Lookup(name)
		if f == nil {
			continue
		}
		defaultValue := f.DefValue
		if defaultValue == "" {
			defaultValue = `""`
		}
		fmt.Fprintf(w, "  -%-28s %s", f.Name, f.Usage)
		if f.DefValue != "" && f.DefValue != "false" {
			fmt.Fprintf(w, " (default %s)", defaultValue)
		}
		fmt.Fprintln(w)
	}
}

func printEffectiveConfig(config *Config) error {
	query := map[string]any{
		"resolve_mode":                         config.ResolveMode,
		"retry_timeout":                        config.RetryTimeout.String(),
		"retries":                              config.Retries,
		"iterative_workers":                    config.IterativeWorkers,
		"iterative_timeout":                    config.IterativeTimeout.String(),
		"iterative_max_depth":                  config.IterativeMaxDepth,
		"iterative_qname_minimize":             config.IterativeQnameMinimize,
		"iterative_cname":                      config.IterativeCNAMEMode,
		"iterative_referral_immediate_servers": config.IterativeReferralImmediateServers,
		"skip_codes":                           config.CodesToSkip,
	}
	if config.ResolveMode == "iterative" {
		query["iterative_transport"] = "af_xdp"
	}

	view := map[string]any{
		"version":    Version,
		"build_time": BuildTime,
		"git_commit": GitCommit,
		"network": map[string]any{
			"interface": config.NIC,
			"queue_id":  config.QueueID,
			"src_mac":   config.SrcMAC,
			"dst_mac":   config.DstMAC,
			"src_ip":    config.SrcIP,
			"xdp_mode":  config.XDPMode,
		},
		"input": map[string]any{
			"domain":      config.DomainName,
			"nameservers": config.Nameservers,
		},
		"query": query,
		"performance": map[string]any{
			"max_batch_size":       config.MaxBatchSize,
			"inflight_limit":       config.InFlightLimit,
			"poll_timeout_ms":      config.PollTimeoutMs,
			"tx_batch_adaptive":    config.TxBatchAdaptive,
			"tx_batch_min":         config.TxBatchMin,
			"tx_batch_start":       config.TxBatchStart,
			"tx_batch_max":         config.TxBatchMax,
			"tx_coalesce_duration": config.TxCoalesceDuration.String(),
			"tx_coalesce_min":      config.TxCoalesceMin,
		},
		"adaptive": map[string]any{
			"traffic":             config.AdaptiveTraffic,
			"goal":                config.AdaptiveGoal,
			"min_inflight":        config.AdaptiveMinInFlight,
			"start_inflight":      config.AdaptiveStartInFlight,
			"max_inflight":        config.AdaptiveMaxInFlight,
			"increase_step":       config.AdaptiveIncreaseStep,
			"decrease":            config.AdaptiveDecrease,
			"interval":            config.AdaptiveInterval.String(),
			"queue_high":          config.AdaptiveQueueHigh,
			"retry_high":          config.AdaptiveRetryHigh,
			"answer_low":          config.AdaptiveAnswerLow,
			"ewma_alpha":          config.AdaptiveEwmaAlpha,
			"useful_scoring":      config.AdaptiveUsefulScoring,
			"retry_budget":        config.AdaptiveRetryBudget,
			"resolver_ucb":        config.AdaptiveResolverUCB,
			"dynamic_retry":       config.AdaptiveDynamicRetry,
			"retry_variance":      config.AdaptiveRetryVariance,
			"min_retry":           config.AdaptiveMinRetry.String(),
			"max_retry":           config.AdaptiveMaxRetry.String(),
			"retry_rtt_scale":     config.AdaptiveRetryRttScale,
			"adaptive_trace_file": config.AdaptiveTraceFile,
		},
		"output": map[string]any{
			"output_file":  config.OutputFile,
			"output_mode":  config.OutputMode,
			"metrics_file": config.MetricsFile,
		},
		"display": map[string]any{
			"verbose":        config.Verbose,
			"quiet":          config.Quiet,
			"stats_interval": config.StatsInterval,
			"progress":       config.ProgressMode,
			"summary":        config.SummaryMode,
			"color":          config.ColorMode,
			"perf_timings":   config.PerfTimings,
		},
	}

	data, err := json.MarshalIndent(view, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = os.Stdout.Write(data)
	return err
}

func warnIfWillTruncate(path string, label string) {
	if path == "" || path == "/dev/null" {
		return
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return
	}
	appLogger.Warn("%s file %s already exists and will be overwritten.", label, path)
}
