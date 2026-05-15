package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fatih/color"
)

// ProgressDisplay manages either a single-line TTY progress view or plain log lines.
type ProgressDisplay struct {
	mu             sync.Mutex
	out            io.Writer
	mode           string
	startTime      time.Time
	totalItems     int64
	lastUpdate     time.Time
	updateInterval time.Duration
	isActive       bool

	colorProgress func(a ...interface{}) string
	colorSuccess  func(a ...interface{}) string
	colorFailed   func(a ...interface{}) string
	colorRetrying func(a ...interface{}) string
	colorStats    func(a ...interface{}) string
}

func NewProgressDisplay(totalItems int64, mode string) *ProgressDisplay {
	return &ProgressDisplay{
		out:            os.Stderr,
		mode:           mode,
		startTime:      time.Now(),
		totalItems:     totalItems,
		updateInterval: 100 * time.Millisecond,
		colorProgress:  color.New(color.FgHiBlue).SprintFunc(),
		colorSuccess:   color.New(color.FgGreen).SprintFunc(),
		colorFailed:    color.New(color.FgRed).SprintFunc(),
		colorRetrying:  color.New(color.FgYellow).SprintFunc(),
		colorStats:     color.New(color.FgCyan).SprintFunc(),
	}
}

func (pd *ProgressDisplay) Start() {
	pd.mu.Lock()
	pd.isActive = true
	pd.mu.Unlock()
}

func (pd *ProgressDisplay) Stop() {
	pd.mu.Lock()
	active := pd.isActive
	pd.isActive = false
	mode := pd.mode
	pd.mu.Unlock()

	if active && mode == "tty" {
		fmt.Fprint(pd.out, "\r\033[K\n")
	}
}

func (pd *ProgressDisplay) Update(update StatsUpdateData) {
	pd.mu.Lock()
	defer pd.mu.Unlock()

	if !pd.isActive {
		return
	}

	now := time.Now()
	if now.Sub(pd.lastUpdate) < pd.updateInterval {
		return
	}
	pd.lastUpdate = now

	if pd.mode == "plain" {
		pd.renderPlainLine(update)
		return
	}
	pd.renderSingleLine(update)
}

func (pd *ProgressDisplay) renderProgressBar(percentage float64, width int) string {
	filled := int(float64(width) * percentage / 100)
	if filled > width {
		filled = width
	}
	if filled < 0 {
		filled = 0
	}

	bar := strings.Repeat("#", filled) + strings.Repeat("-", width-filled)
	return pd.colorProgress(bar)
}

func (pd *ProgressDisplay) calculateETA(processed int64) string {
	if processed == 0 {
		return "calculating"
	}

	elapsed := time.Since(pd.startTime)
	rate := float64(processed) / elapsed.Seconds()
	if rate == 0 {
		return "inf"
	}

	remaining := pd.totalItems - processed
	if remaining <= 0 {
		return "completing"
	}

	eta := time.Duration(float64(remaining) / rate * float64(time.Second))
	return formatDuration(eta)
}

func (pd *ProgressDisplay) progressParts(update StatsUpdateData) (int64, float64, string, string) {
	success := int64(update.RespondedDomains)
	failed := int64(update.FailedDomains)
	processed := success + failed
	percentage := 0.0
	if pd.totalItems > 0 {
		percentage = float64(processed) / float64(pd.totalItems) * 100
	}
	if percentage > 100 {
		percentage = 100
	}

	eta := pd.calculateETA(processed)
	elapsed := formatDuration(time.Since(pd.startTime))
	return processed, percentage, eta, elapsed
}

func (pd *ProgressDisplay) renderSingleLine(update StatsUpdateData) {
	_, percentage, eta, elapsed := pd.progressParts(update)
	progressBar := pd.renderProgressBar(percentage, 15)
	queueRatio := 0.0
	if update.PacketQueueCapacity > 0 {
		queueRatio = float64(update.PacketQueueSize) / float64(update.PacketQueueCapacity) * 100
	}

	dropPart := ""
	if update.BPFDrops > 0 || update.UserSpaceDrops > 0 {
		dropPart = fmt.Sprintf(" drops=%d/%d", update.BPFDrops, update.UserSpaceDrops)
	}

	fmt.Fprintf(pd.out,
		"\r%s %s %.1f%% | ok=%s fail=%s retry=%s | qps=%.0f useful=%.0f/s | net=%.1fMB/s tx=%.1f rx=%.1f | inflight=%s q=%.0f%%%s | eta=%s %s",
		pd.colorStats("Progress:"),
		progressBar,
		percentage,
		pd.colorSuccess(formatNumber(int64(update.RespondedDomains))),
		pd.colorFailed(formatNumber(int64(update.FailedDomains))),
		pd.colorRetrying(formatNumber(int64(update.RetryingDomains))),
		update.SmoothedPacketsPerSecRaw,
		update.UsefulAnswersPerSecond,
		update.TotalMegabytesPerSecond,
		update.TxMegabytesPerSecond,
		update.RxMegabytesPerSecond,
		pd.colorStats(formatNumber(int64(update.InFlightDomains))),
		queueRatio,
		dropPart,
		pd.colorStats(eta),
		pd.colorStats(elapsed),
	)
}

func (pd *ProgressDisplay) renderPlainLine(update StatsUpdateData) {
	_, percentage, eta, elapsed := pd.progressParts(update)
	fmt.Fprintf(pd.out,
		"progress %.1f%% ok=%s fail=%s retry=%s qps=%.0f useful=%.0f/s net=%.1fMB/s tx=%.1fMB/s rx=%.1fMB/s inflight=%s eta=%s elapsed=%s\n",
		percentage,
		formatNumber(int64(update.RespondedDomains)),
		formatNumber(int64(update.FailedDomains)),
		formatNumber(int64(update.RetryingDomains)),
		update.SmoothedPacketsPerSecRaw,
		update.UsefulAnswersPerSecond,
		update.TotalMegabytesPerSecond,
		update.TxMegabytesPerSecond,
		update.RxMegabytesPerSecond,
		formatNumber(int64(update.InFlightDomains)),
		eta,
		elapsed,
	)
}

func formatNumber(n int64) string {
	if n < 1000 {
		return fmt.Sprintf("%d", n)
	} else if n < 1000000 {
		return fmt.Sprintf("%.1fk", float64(n)/1000)
	}
	return fmt.Sprintf("%.1fM", float64(n)/1000000)
}

func formatDuration(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%.0fs", d.Seconds())
	} else if d < time.Hour {
		return fmt.Sprintf("%dm %ds", int(d.Minutes()), int(d.Seconds())%60)
	}
	hours := int(d.Hours())
	minutes := int(d.Minutes()) % 60
	return fmt.Sprintf("%dh %dm", hours, minutes)
}
