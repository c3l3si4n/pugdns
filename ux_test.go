package main

import "testing"

func TestConfigValidatesOperatorUXModes(t *testing.T) {
	config := DefaultConfig()
	config.NIC = "eth0"
	config.ProgressMode = "plain"
	config.SummaryMode = "json"
	config.ColorMode = "never"
	if err := config.Validate(); err != nil {
		t.Fatalf("expected valid UX modes: %v", err)
	}

	config.ProgressMode = "spinner"
	if err := config.Validate(); err == nil {
		t.Fatal("expected invalid progress mode to fail")
	}

	config.ProgressMode = "auto"
	config.SummaryMode = "yaml"
	if err := config.Validate(); err == nil {
		t.Fatal("expected invalid summary mode to fail")
	}

	config.SummaryMode = "text"
	config.ColorMode = "sometimes"
	if err := config.Validate(); err == nil {
		t.Fatal("expected invalid color mode to fail")
	}
}

func TestDiagnoseRunPrioritizesActionableBottlenecks(t *testing.T) {
	var report runtimeMetricsReport
	report.Domains.WriteErrors = 1
	if got, _ := diagnoseRun(report); got != "output-writer-errors" {
		t.Fatalf("unexpected bottleneck: %s", got)
	}

	report = runtimeMetricsReport{}
	report.Rx.BPFRingbufDrops = 3
	if got, _ := diagnoseRun(report); got != "rx-drop-pressure" {
		t.Fatalf("unexpected bottleneck: %s", got)
	}

	report = runtimeMetricsReport{}
	report.Tx.DescriptorStarves = 2
	if got, _ := diagnoseRun(report); got != "tx-descriptor-pressure" {
		t.Fatalf("unexpected bottleneck: %s", got)
	}

	report = runtimeMetricsReport{}
	report.QueryEfficiency.DomainsRetryPct = 45
	if got, _ := diagnoseRun(report); got != "resolver-instability-or-retry-waste" {
		t.Fatalf("unexpected bottleneck: %s", got)
	}
}
