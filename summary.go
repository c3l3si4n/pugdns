package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type compactRunSummary struct {
	Status          string         `json:"status"`
	Duration        float64        `json:"duration_seconds"`
	Domains         map[string]any `json:"domains"`
	Throughput      map[string]any `json:"throughput"`
	Efficiency      map[string]any `json:"efficiency"`
	Drops           map[string]any `json:"drops"`
	Adaptive        map[string]any `json:"adaptive"`
	Bottleneck      string         `json:"bottleneck"`
	Recommendations []string       `json:"recommendations"`
}

func renderRunSummary(config *Config, report runtimeMetricsReport, failedDomains []string) {
	if config.SummaryMode == "none" {
		return
	}
	summary := buildCompactRunSummary(report)
	if config.SummaryMode == "json" {
		data, err := json.Marshal(summary)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to marshal summary: %v\n", err)
			return
		}
		fmt.Fprintf(os.Stdout, "%s\n", data)
		return
	}
	renderTextRunSummary(report, summary, failedDomains)
}

func buildCompactRunSummary(report runtimeMetricsReport) compactRunSummary {
	bottleneck, recommendations := diagnoseRun(report)
	status := "completed"
	if report.Domains.WriteErrors > 0 {
		status = "completed_with_write_errors"
	} else if report.Domains.Failed > 0 {
		status = "completed_with_dns_failures"
	}

	return compactRunSummary{
		Status:   status,
		Duration: report.DurationSeconds,
		Domains: map[string]any{
			"input":      report.Domains.Input,
			"unique":     report.Domains.Unique,
			"processed":  report.Domains.Processed,
			"successful": report.Domains.Successful,
			"failed":     report.Domains.Failed,
			"skipped":    report.Domains.Skipped,
		},
		Throughput: map[string]any{
			"tx_mbps":        report.Throughput.TxMegabytesPerSecond,
			"rx_mbps":        report.Throughput.RxMegabytesPerSecond,
			"total_mbps":     report.Throughput.TotalMegabytesPerSecond,
			"total_gbps":     report.Throughput.TotalGigabytesPerSecond,
			"useful_rx_mbps": report.Throughput.UsefulRxMegabytesPerSecond,
			"wasted_tx_mbps": report.Throughput.WastedTxMegabytesPerSecond,
			"answers_per_tx": report.Throughput.AnswersPerTxPacket,
			"retry_tx_ratio": report.Throughput.RetryTxRatio,
		},
		Efficiency: map[string]any{
			"first_attempt_success_pct":  report.QueryEfficiency.FirstAttemptSuccessPct,
			"domains_retry_pct":          report.QueryEfficiency.DomainsRetryPct,
			"average_packets_per_domain": report.QueryEfficiency.AveragePacketsPerDomain,
		},
		Drops: map[string]any{
			"bpf_ringbuf":           report.Rx.BPFRingbufDrops,
			"userspace":             report.Rx.UserSpaceDrops,
			"xdp_rx_dropped":        report.XDP.RxDropped,
			"xdp_rx_ring_full":      report.XDP.RxRingFull,
			"tx_descriptor_starves": report.Tx.DescriptorStarves,
		},
		Adaptive: map[string]any{
			"enabled":          report.Adaptive.Enabled,
			"current_inflight": report.Adaptive.CurrentInFlight,
			"increases":        report.Adaptive.Increases,
			"decreases":        report.Adaptive.Decreases,
			"holds":            report.Adaptive.Holds,
			"last_reason":      report.Adaptive.LastReason,
		},
		Bottleneck:      bottleneck,
		Recommendations: recommendations,
	}
}

func renderTextRunSummary(report runtimeMetricsReport, summary compactRunSummary, failedDomains []string) {
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, strings.Repeat("=", 60))
	fmt.Fprintln(os.Stderr, "PugDNS Scan Report")
	fmt.Fprintln(os.Stderr, strings.Repeat("=", 60))
	fmt.Fprintf(os.Stderr, "Status: %s\n", summary.Status)
	fmt.Fprintf(os.Stderr, "Runtime: %s | Average rate: %.0f queries/sec\n", formatDurationSeconds(report.DurationSeconds), averageDomainRate(report))
	fmt.Fprintf(os.Stderr, "Domains: input=%s unique=%s successful=%s failed=%s skipped=%s\n",
		formatNumber(int64(report.Domains.Input)),
		formatNumber(int64(report.Domains.Unique)),
		formatNumber(report.Domains.Successful),
		formatNumber(int64(report.Domains.Failed)),
		formatNumber(report.Domains.Skipped),
	)
	fmt.Fprintf(os.Stderr, "Throughput: total=%.2f MB/s (%.4f GB/s) tx=%.2f MB/s rx=%.2f MB/s useful-rx=%.2f MB/s\n",
		report.Throughput.TotalMegabytesPerSecond,
		report.Throughput.TotalGigabytesPerSecond,
		report.Throughput.TxMegabytesPerSecond,
		report.Throughput.RxMegabytesPerSecond,
		report.Throughput.UsefulRxMegabytesPerSecond,
	)
	fmt.Fprintf(os.Stderr, "Efficiency: first-attempt=%.1f%% retry-domains=%.1f%% packets/domain=%.2f retry-tx=%.1f%%\n",
		report.QueryEfficiency.FirstAttemptSuccessPct,
		report.QueryEfficiency.DomainsRetryPct,
		report.QueryEfficiency.AveragePacketsPerDomain,
		report.Throughput.RetryTxRatio*100,
	)
	fmt.Fprintf(os.Stderr, "Network: sent=%s received=%s loss=%.2f%% bpf-drops=%d userspace-drops=%d xdp-rx-drops=%d\n",
		formatNumber(int64(report.XDP.Completed)),
		formatNumber(int64(report.Rx.CacheWrites)),
		networkLossPercent(report),
		report.Rx.BPFRingbufDrops,
		report.Rx.UserSpaceDrops,
		report.XDP.RxDropped,
	)
	if report.Adaptive.Enabled {
		fmt.Fprintf(os.Stderr, "Adaptive: inflight=%d inc=%d dec=%d hold=%d reason=%s\n",
			report.Adaptive.CurrentInFlight,
			report.Adaptive.Increases,
			report.Adaptive.Decreases,
			report.Adaptive.Holds,
			report.Adaptive.LastReason,
		)
	}
	fmt.Fprintf(os.Stderr, "Bottleneck: %s\n", summary.Bottleneck)
	for _, recommendation := range summary.Recommendations {
		fmt.Fprintf(os.Stderr, "Recommendation: %s\n", recommendation)
	}
	if len(failedDomains) > 0 {
		limit := len(failedDomains)
		if limit > 5 {
			limit = 5
		}
		fmt.Fprintf(os.Stderr, "Failed sample: %s\n", strings.Join(failedDomains[:limit], ", "))
	}
	fmt.Fprintln(os.Stderr, strings.Repeat("=", 60))
}

func diagnoseRun(report runtimeMetricsReport) (string, []string) {
	recommendations := make([]string, 0, 4)
	switch {
	case report.Domains.WriteErrors > 0:
		recommendations = append(recommendations, "check output path, disk space, and filesystem throughput")
		return "output-writer-errors", recommendations
	case report.Rx.BPFRingbufDrops > 0 || report.Rx.UserSpaceDrops > 0 || report.XDP.RxDropped > 0 || report.XDP.RxRingFull > 0:
		recommendations = append(recommendations, "reduce in-flight pressure or increase resolver pool quality before chasing TX throughput")
		recommendations = append(recommendations, "capture metrics with -metrics-file and inspect rx/xdp drop counters")
		return "rx-drop-pressure", recommendations
	case report.Tx.DescriptorStarves > 0 || report.XDP.TxRingEmptyDescriptors > 0 || report.Tx.PartialSubmissions > 0:
		recommendations = append(recommendations, "keep adaptive TX batching enabled and avoid manual tx-batch limits unless benchmarking")
		recommendations = append(recommendations, "try a smaller -maxbatch if descriptor starvation persists")
		return "tx-descriptor-pressure", recommendations
	case report.ResolverSummary.ResolversInCooldown > 0 || report.QueryEfficiency.DomainsRetryPct > 40 || report.Throughput.RetryTxRatio > 0.35:
		recommendations = append(recommendations, "use a larger or more stable resolver list and compare against the trusted resolver set")
		recommendations = append(recommendations, "try -adaptive-goal balanced when resolver instability matters more than link saturation")
		return "resolver-instability-or-retry-waste", recommendations
	case report.Throughput.TotalMegabytesPerSecond > 100 && report.Domains.Failed == 0:
		recommendations = append(recommendations, "run a benchmark repeat with -metrics-file to confirm stability")
		return "healthy-link-saturated", recommendations
	default:
		recommendations = append(recommendations, "inspect the metrics JSON for resolver distribution and adaptive controller decisions")
		return "no-obvious-bottleneck", recommendations
	}
}

func averageDomainRate(report runtimeMetricsReport) float64 {
	if report.DurationSeconds <= 0 {
		return 0
	}
	return float64(report.Domains.Processed) / report.DurationSeconds
}

func networkLossPercent(report runtimeMetricsReport) float64 {
	if report.XDP.Completed == 0 {
		return 0
	}
	return (1 - float64(report.Rx.CacheWrites)/float64(report.XDP.Completed)) * 100
}

func formatDurationSeconds(seconds float64) string {
	if seconds < 0 {
		seconds = 0
	}
	return formatDuration(time.Duration(seconds * float64(time.Second)))
}
