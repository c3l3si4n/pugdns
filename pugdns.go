package main

import (
	"bufio"
	"bytes"
	"container/heap"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"runtime"
	"runtime/pprof"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/alphadose/haxmap"
	"github.com/miekg/dns"
	"github.com/slavc/xdp"
	"github.com/vishvananda/netlink"
	"golang.org/x/exp/rand"
	"golang.org/x/sys/unix"
)

// Version information
var (
	Version   = "dev"
	BuildTime = "unknown"
	GitCommit = "unknown"
)

type PacketInfo struct {
	Domain         string
	PacketBytes    []byte
	Attempt        int
	ResolverIndex  int
	ReusablePacket bool
}

type DomainStatus struct {
	AttemptsMade          int
	Responded             bool
	LastAttempt           time.Time
	LastResolverIndex     int
	PreviousAttempt       time.Time
	PreviousResolverIndex int
}

type retryEntry struct {
	FQDN          string
	Attempt       int
	Due           time.Time
	SentAt        time.Time
	ResolverIndex int
}

type retryMinHeap []retryEntry

func (h retryMinHeap) Len() int {
	return len(h)
}

func (h retryMinHeap) Less(i, j int) bool {
	return h[i].Due.Before(h[j].Due)
}

func (h retryMinHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
}

func (h *retryMinHeap) Push(x any) {
	*h = append(*h, x.(retryEntry))
}

func (h *retryMinHeap) Pop() any {
	old := *h
	lastIndex := len(old) - 1
	item := old[lastIndex]
	old[lastIndex] = retryEntry{}
	*h = old[:lastIndex]
	return item
}

type retryScheduler struct {
	items retryMinHeap
}

func newRetryScheduler(capacity int) *retryScheduler {
	scheduler := &retryScheduler{
		items: make(retryMinHeap, 0, capacity),
	}
	heap.Init(&scheduler.items)
	return scheduler
}

func (s *retryScheduler) Schedule(fqdn string, attempt int, due time.Time, sentAt time.Time, resolverIndex int) {
	heap.Push(&s.items, retryEntry{FQDN: fqdn, Attempt: attempt, Due: due, SentAt: sentAt, ResolverIndex: resolverIndex})
	atomic.AddUint64(&retryDeadlinesScheduled, 1)
}

func (s *retryScheduler) Defer(entry retryEntry, due time.Time) {
	entry.Due = due
	heap.Push(&s.items, entry)
	atomic.AddUint64(&retryDeadlinesDeferred, 1)
}

func (s *retryScheduler) PopDue(now time.Time) (retryEntry, bool) {
	if len(s.items) == 0 || s.items[0].Due.After(now) {
		return retryEntry{}, false
	}
	atomic.AddUint64(&retryDeadlinesPopped, 1)
	return heap.Pop(&s.items).(retryEntry), true
}

type StatsUpdateData struct {
	TotalDomains             int
	RespondedDomains         int
	RetryingDomains          int
	FailedDomains            int
	InFlightDomains          int
	PacketQueueSize          int
	PacketQueueCapacity      int
	ReceivedPackets          uint64
	PacketsSentRaw           uint64
	PacketsPerSecRaw         uint64
	AvgPacketsPerSecRaw      float64
	SmoothedPacketsPerSecRaw float64
	TxMegabytesPerSecond     float64
	RxMegabytesPerSecond     float64
	TotalMegabytesPerSecond  float64
	UsefulAnswersPerSecond   float64
	BPFDrops                 uint64
	UserSpaceDrops           uint64
	Duration                 float64
}

// Performance-related globals
var (
	performanceTimings = make(map[string]*atomic.Uint64)
	performanceCounts  = make(map[string]*atomic.Uint64)
	performanceMutex   sync.Mutex
	performanceEnabled atomic.Bool
)

const pooledPacketBufferMaxCap = 2048

var packetByteBufferPool = sync.Pool{
	New: func() any {
		return make([]byte, 0, 512)
	},
}

func acquirePacketByteBuffer(size int) []byte {
	if size <= 0 {
		return nil
	}
	buffer := packetByteBufferPool.Get().([]byte)
	if cap(buffer) < size {
		return make([]byte, size)
	}
	return buffer[:size]
}

func releasePacketByteBuffer(buffer []byte) {
	if cap(buffer) == 0 || cap(buffer) > pooledPacketBufferMaxCap {
		return
	}
	packetByteBufferPool.Put(buffer[:0])
}

// ShardedHaxMap provides a sharded cache to reduce lock contention.
type ShardedHaxMap struct {
	shards    []*haxmap.Map[string, []byte]
	numShards uint32
}

// NewShardedHaxMap creates and initializes a new sharded map.
func NewShardedHaxMap(numShards uint32) *ShardedHaxMap {
	if numShards == 0 {
		numShards = 1
	}
	shm := &ShardedHaxMap{
		shards:    make([]*haxmap.Map[string, []byte], numShards),
		numShards: numShards,
	}
	for i := uint32(0); i < numShards; i++ {
		shm.shards[i] = haxmap.New[string, []byte]()
	}
	return shm
}

func (shm *ShardedHaxMap) getShardIndex(key string) uint32 {
	const (
		fnvOffset32 = uint32(2166136261)
		fnvPrime32  = uint32(16777619)
	)
	hash := fnvOffset32
	for i := 0; i < len(key); i++ {
		hash ^= uint32(key[i])
		hash *= fnvPrime32
	}
	return hash % shm.numShards
}

// Set adds a key-value pair to the appropriate shard.
func (shm *ShardedHaxMap) Set(key string, value []byte) {
	shardIndex := shm.getShardIndex(key)
	shm.shards[shardIndex].Set(key, value)
}

// Get retrieves a value from the appropriate shard.
func (shm *ShardedHaxMap) Get(key string) ([]byte, bool) {
	shardIndex := shm.getShardIndex(key)
	return shm.shards[shardIndex].Get(key)
}

// Del removes a key from the appropriate shard.
func (shm *ShardedHaxMap) Del(key string) {
	shardIndex := shm.getShardIndex(key)
	shm.shards[shardIndex].Del(key)
}

// ForEach iterates over all key-value pairs in all shards.
func (shm *ShardedHaxMap) ForEach(f func(string, []byte) bool) {
	for _, shard := range shm.shards {
		cont := true
		shard.ForEach(func(key string, val []byte) bool {
			cont = f(key, val)
			return cont
		})
		if !cont {
			break
		}
	}
}

// Len returns the total number of items across all shards.
func (shm *ShardedHaxMap) Len() int {
	var total int
	for _, shard := range shm.shards {
		total += int(shard.Len())
	}
	return total
}

func observePacketQueueLen(n int) {
	value := int64(n)
	for {
		current := packetQueueHighWater.Load()
		if value <= current || packetQueueHighWater.CompareAndSwap(current, value) {
			return
		}
	}
}

func boundedPacketQueueCapacity(maxBatchSize int) int {
	const (
		minPacketQueueCapacity = 2048
		maxPacketQueueCapacity = 262144
	)

	if maxBatchSize <= 0 {
		return minPacketQueueCapacity
	}

	capacity := maxBatchSize * 4
	if capacity < minPacketQueueCapacity {
		return minPacketQueueCapacity
	}
	if capacity > maxPacketQueueCapacity {
		return maxPacketQueueCapacity
	}
	return capacity
}

func boundedFeedBatchSize(maxBatchSize int) int {
	const maxFeedBatchSize = 65536
	if maxBatchSize <= 0 {
		return 1
	}
	size := maxBatchSize * 2
	if size > maxFeedBatchSize {
		return maxFeedBatchSize
	}
	return size
}

func boundedResponseQueueCapacity(maxBatchSize int) int {
	const (
		minResponseQueueCapacity = 8192
		maxResponseQueueCapacity = 1048576
	)

	if maxBatchSize <= 0 {
		return minResponseQueueCapacity
	}

	capacity := maxBatchSize * 2
	if capacity < minResponseQueueCapacity {
		return minResponseQueueCapacity
	}
	if capacity > maxResponseQueueCapacity {
		return maxResponseQueueCapacity
	}
	return capacity
}

type adaptiveTrafficController struct {
	enabled            bool
	current            int
	initial            int
	start              int
	min                int
	max                int
	increaseStep       int
	decreaseFactor     float64
	interval           time.Duration
	queueHigh          float64
	retryHigh          float64
	answerLow          float64
	goal               string
	alpha              float64
	usefulScoring      bool
	dynamicRetryBudget bool

	lastCheck              time.Time
	lastTxBytes            uint64
	lastRxBytes            uint64
	lastUsefulRxBytes      uint64
	lastSubmittedPackets   uint64
	lastRetryPackets       uint64
	lastCacheWrites        uint64
	lastDescriptorStarves  uint64
	lastPartialSubmissions uint64
	lastBPFDrops           uint64
	lastUserDrops          uint64

	bestScore           float64
	lastScore           float64
	lastTxMBps          float64
	lastRxMBps          float64
	lastUsefulRxMBps    float64
	lastResponseRate    float64
	lastRetryRatio      float64
	lastAnswerRatio     float64
	lastQueuePressure   float64
	lastPendingPressure float64
	lastInputBacklog    int
	ewmaTxMBps          float64
	ewmaRxMBps          float64
	ewmaUsefulRxMBps    float64
	ewmaRetryRatio      float64
	ewmaAnswerRatio     float64
	ewmaQueuePressure   float64
	ewmaPendingPressure float64
	lastDecision        string
	lastReason          string
	increases           uint64
	decreases           uint64
	holds               uint64
	queuePressureStreak uint64
	retryPressureStreak uint64
	retryBudget         int
	traceFile           *os.File
	traceWriter         *bufio.Writer
	bestScoreSeen       bool
}

type adaptiveControllerSnapshot struct {
	Enabled             bool    `json:"enabled"`
	CurrentInFlight     int     `json:"current_inflight"`
	InitialInFlight     int     `json:"initial_inflight"`
	StartInFlight       int     `json:"start_inflight"`
	MinInFlight         int     `json:"min_inflight"`
	MaxInFlight         int     `json:"max_inflight"`
	IncreaseStep        int     `json:"increase_step"`
	DecreaseFactor      float64 `json:"decrease_factor"`
	Interval            string  `json:"interval"`
	Increases           uint64  `json:"increases"`
	Decreases           uint64  `json:"decreases"`
	Holds               uint64  `json:"holds"`
	QueuePressureStreak uint64  `json:"queue_pressure_streak"`
	RetryPressureStreak uint64  `json:"retry_pressure_streak"`
	Goal                string  `json:"goal"`
	EwmaAlpha           float64 `json:"ewma_alpha"`
	UsefulScoring       bool    `json:"useful_scoring"`
	DynamicRetryBudget  bool    `json:"dynamic_retry_budget"`
	LastDecision        string  `json:"last_decision"`
	LastReason          string  `json:"last_reason"`
	LastScore           float64 `json:"last_score"`
	BestScore           float64 `json:"best_score"`
	LastTxMBps          float64 `json:"last_tx_mbps"`
	LastRxMBps          float64 `json:"last_rx_mbps"`
	LastUsefulRxMBps    float64 `json:"last_useful_rx_mbps"`
	LastResponseRate    float64 `json:"last_response_rate"`
	LastRetryRatio      float64 `json:"last_retry_ratio"`
	LastAnswerRatio     float64 `json:"last_answer_ratio"`
	LastQueuePressure   float64 `json:"last_queue_pressure"`
	LastPendingPressure float64 `json:"last_pending_pressure"`
	LastInputBacklog    int     `json:"last_input_backlog"`
	EwmaTxMBps          float64 `json:"ewma_tx_mbps"`
	EwmaRxMBps          float64 `json:"ewma_rx_mbps"`
	EwmaUsefulRxMBps    float64 `json:"ewma_useful_rx_mbps"`
	EwmaRetryRatio      float64 `json:"ewma_retry_ratio"`
	EwmaAnswerRatio     float64 `json:"ewma_answer_ratio"`
	EwmaQueuePressure   float64 `json:"ewma_queue_pressure"`
	EwmaPendingPressure float64 `json:"ewma_pending_pressure"`
	RetryQueueLimit     int     `json:"retry_queue_limit"`
}

func newAdaptiveTrafficController(config *Config) *adaptiveTrafficController {
	initial := config.InFlightLimit
	if initial <= 0 {
		initial = config.MaxBatchSize
	}
	minInFlight := config.AdaptiveMinInFlight
	if minInFlight <= 0 {
		minInFlight = initial
	}
	maxInFlight := config.AdaptiveMaxInFlight
	if maxInFlight <= 0 {
		maxInFlight = initial
	}
	if minInFlight > maxInFlight {
		minInFlight = maxInFlight
	}
	if !config.AdaptiveTraffic {
		minInFlight = initial
		maxInFlight = initial
	}

	startInFlight := initial
	if config.AdaptiveTraffic {
		startInFlight = config.AdaptiveStartInFlight
		if startInFlight <= 0 {
			divisor := 8
			switch config.AdaptiveGoal {
			case "throughput":
				divisor = 2
			case "yield":
				divisor = 16
			}
			startInFlight = maxInFlight / divisor
			if startInFlight < minInFlight {
				startInFlight = minInFlight
			}
		}
	}
	startInFlight = clampInt(startInFlight, minInFlight, maxInFlight)

	controller := &adaptiveTrafficController{
		enabled:            config.AdaptiveTraffic,
		current:            startInFlight,
		initial:            initial,
		start:              startInFlight,
		min:                minInFlight,
		max:                maxInFlight,
		increaseStep:       config.AdaptiveIncreaseStep,
		decreaseFactor:     config.AdaptiveDecrease,
		interval:           config.AdaptiveInterval,
		queueHigh:          config.AdaptiveQueueHigh,
		retryHigh:          config.AdaptiveRetryHigh,
		answerLow:          config.AdaptiveAnswerLow,
		goal:               config.AdaptiveGoal,
		alpha:              config.AdaptiveEwmaAlpha,
		usefulScoring:      config.AdaptiveUsefulScoring,
		dynamicRetryBudget: config.AdaptiveRetryBudget,
		lastDecision:       "init",
		lastReason:         "initial",
	}
	if controller.alpha <= 0 || controller.alpha > 1 {
		controller.alpha = 0.35
	}
	if controller.increaseStep <= 0 {
		controller.increaseStep = controller.min
	}
	if controller.interval <= 0 {
		controller.interval = 50 * time.Millisecond
	}
	if controller.decreaseFactor <= 0 || controller.decreaseFactor >= 1 {
		controller.decreaseFactor = 0.70
	}
	if controller.queueHigh <= 0 || controller.queueHigh > 1 {
		controller.queueHigh = 0.85
	}
	if controller.retryHigh <= 0 {
		controller.retryHigh = 0.80
	}
	controller.updateRetryBudget()
	if config.AdaptiveTraceFile != "" {
		file, err := os.Create(config.AdaptiveTraceFile)
		if err != nil {
			appLogger.Warn("Failed to create adaptive trace file %s: %v", config.AdaptiveTraceFile, err)
		} else {
			controller.traceFile = file
			controller.traceWriter = bufio.NewWriterSize(file, 65536)
		}
	}
	return controller
}

func clampInt(value, minValue, maxValue int) int {
	if value < minValue {
		return minValue
	}
	if value > maxValue {
		return maxValue
	}
	return value
}

func ratio(numerator, denominator uint64) float64 {
	if denominator == 0 {
		return 0
	}
	return float64(numerator) / float64(denominator)
}

func cappedRatio(numerator, denominator uint64) float64 {
	value := ratio(numerator, denominator)
	if value > 1 {
		return 1
	}
	return value
}

func defaultXDPSocketOptions() *xdp.SocketOptions {
	return &xdp.SocketOptions{
		NumFrames:              4096,
		FrameSize:              2048,
		FillRingNumDescs:       2048,
		CompletionRingNumDescs: 2048,
		RxRingNumDescs:         64,
		TxRingNumDescs:         2048,
	}
}

func (c *adaptiveTrafficController) CurrentInFlight() int {
	if c == nil {
		return 1
	}
	return c.current
}

func (c *adaptiveTrafficController) FeedCapacity(pending int) int {
	if c == nil {
		return 0
	}
	capacity := c.current - pending
	if capacity < 0 {
		return 0
	}
	return capacity
}

func (c *adaptiveTrafficController) RetryQueueLimit() int {
	if c == nil || !c.enabled {
		return int(^uint(0) >> 1)
	}
	if c.retryBudget <= 0 {
		c.updateRetryBudget()
	}
	return c.retryBudget
}

func (c *adaptiveTrafficController) updateRetryBudget() {
	if c == nil {
		return
	}
	divisor := 8
	switch c.goal {
	case "throughput":
		divisor = 4
	case "yield":
		divisor = 16
	}
	limit := c.current / divisor
	if limit < 1024 {
		limit = 1024
	}
	if limit > 65536 {
		limit = 65536
	}
	if !c.dynamicRetryBudget {
		c.retryBudget = limit
		return
	}

	pressureFactor := 1.0
	if c.ewmaQueuePressure >= c.queueHigh {
		pressureFactor *= 0.50
	}
	if c.ewmaRetryRatio > c.retryHigh && c.ewmaAnswerRatio < c.answerLow {
		pressureFactor *= 0.25
	} else if c.ewmaRetryRatio > c.retryHigh {
		pressureFactor *= 0.50
	}
	if c.goal == "yield" {
		pressureFactor *= 0.75
	}
	if c.goal == "throughput" && c.ewmaAnswerRatio >= c.answerLow && c.ewmaRetryRatio < c.retryHigh*0.50 {
		pressureFactor *= 1.25
	}

	limit = int(float64(limit) * pressureFactor)
	if limit < 256 {
		limit = 256
	}
	if limit > 65536 {
		limit = 65536
	}
	c.retryBudget = limit
}

func (c *adaptiveTrafficController) Observe(now time.Time, pending int, inputBacklog int, packetQueueLen int, packetQueueCap int) {
	if c == nil || !c.enabled {
		return
	}

	queuePressure := 0.0
	if packetQueueCap > 0 {
		queuePressure = float64(packetQueueLen) / float64(packetQueueCap)
	}
	pendingPressure := 0.0
	if c.current > 0 {
		pendingPressure = float64(pending) / float64(c.current)
		if pendingPressure > 1 {
			pendingPressure = 1
		}
	}

	if c.lastCheck.IsZero() {
		c.captureCounters(now)
		c.lastQueuePressure = queuePressure
		c.lastPendingPressure = pendingPressure
		c.lastInputBacklog = inputBacklog
		if inputBacklog > c.current/2 && c.current < c.max {
			c.increaseWindow()
			c.updateRetryBudget()
			c.lastDecision = "increase"
			c.lastReason = "startup_input_backlog"
		}
		return
	}

	elapsed := now.Sub(c.lastCheck)
	if elapsed < c.interval && queuePressure < c.queueHigh {
		return
	}
	if elapsed <= 0 {
		return
	}

	txBytes := atomic.LoadUint64(&senderSubmittedBytes)
	rxBytes := atomic.LoadUint64(&rxFrameBytesReceived)
	usefulRxBytes := atomic.LoadUint64(&usefulRxFrameBytes)
	submittedPackets := atomic.LoadUint64(&senderSubmittedPackets)
	retryPackets := atomic.LoadUint64(&retryPacketsQueued)
	cacheWriteCount := atomic.LoadUint64(&cacheWrites)
	descriptorStarves := atomic.LoadUint64(&senderDescriptorStarves)
	partialSubmissions := atomic.LoadUint64(&senderPartialSubmissions)

	dropMutex.RLock()
	bpfDrops := bpfDropCount
	userDrops := userspaceDropCount
	dropMutex.RUnlock()

	elapsedSeconds := elapsed.Seconds()
	txDelta := txBytes - c.lastTxBytes
	rxDelta := rxBytes - c.lastRxBytes
	usefulRxDelta := usefulRxBytes - c.lastUsefulRxBytes
	submittedDelta := submittedPackets - c.lastSubmittedPackets
	retryDelta := retryPackets - c.lastRetryPackets
	cacheDelta := cacheWriteCount - c.lastCacheWrites
	starveDelta := descriptorStarves - c.lastDescriptorStarves
	partialDelta := partialSubmissions - c.lastPartialSubmissions
	bpfDropDelta := bpfDrops - c.lastBPFDrops
	userDropDelta := userDrops - c.lastUserDrops

	txMBps := megabytesPerSecond(txDelta, elapsedSeconds)
	rxMBps := megabytesPerSecond(rxDelta, elapsedSeconds)
	usefulRxMBps := megabytesPerSecond(usefulRxDelta, elapsedSeconds)
	responseRate := float64(cacheDelta) / elapsedSeconds
	retryRatio := cappedRatio(retryDelta, submittedDelta)
	answerRatio := cappedRatio(cacheDelta, submittedDelta)
	c.ewmaTxMBps = updateEWMA(c.ewmaTxMBps, txMBps, c.alpha)
	c.ewmaRxMBps = updateEWMA(c.ewmaRxMBps, rxMBps, c.alpha)
	c.ewmaUsefulRxMBps = updateEWMA(c.ewmaUsefulRxMBps, usefulRxMBps, c.alpha)
	c.ewmaRetryRatio = updateEWMA(c.ewmaRetryRatio, retryRatio, c.alpha)
	c.ewmaAnswerRatio = updateEWMA(c.ewmaAnswerRatio, answerRatio, c.alpha)
	c.ewmaQueuePressure = updateEWMA(c.ewmaQueuePressure, queuePressure, c.alpha)
	c.ewmaPendingPressure = updateEWMA(c.ewmaPendingPressure, pendingPressure, c.alpha)
	totalMBps := c.ewmaTxMBps + c.ewmaRxMBps
	activeTraffic := submittedDelta > 0 || retryDelta > 0 || rxDelta > 0 || cacheDelta > 0
	demanded := inputBacklog > 0 || pendingPressure > 0.50 || packetQueueLen > 0
	score := c.score()
	queuePressureHigh := queuePressure >= 0.98 || c.ewmaQueuePressure >= c.queueHigh
	retryPressureHigh := c.ewmaRetryRatio > c.retryHigh && c.ewmaAnswerRatio < c.answerLow
	if queuePressureHigh {
		c.queuePressureStreak++
	} else {
		c.queuePressureStreak = 0
	}
	if retryPressureHigh {
		c.retryPressureStreak++
	} else {
		c.retryPressureStreak = 0
	}

	decision := "hold"
	reason := "steady"

	switch {
	case bpfDropDelta > 0 || userDropDelta > 0:
		c.decreaseWindow(0.50)
		decision = "decrease"
		reason = "drop"
	case partialDelta > 0:
		c.decreaseWindow(c.decreaseFactor)
		decision = "decrease"
		reason = "partial_submission"
	case queuePressureHigh && (queuePressure >= 0.98 || c.queuePressureStreak >= 2):
		c.decreaseWindow(c.decreaseFactor)
		decision = "decrease"
		reason = "packet_queue_pressure"
	case queuePressureHigh:
		c.holds++
		reason = "packet_queue_pressure_watch"
	case retryPressureHigh && c.retryPressureStreak >= 4:
		c.decreaseWindow(c.decreaseFactor)
		decision = "decrease"
		reason = "retry_pressure"
	case retryPressureHigh:
		c.holds++
		reason = "retry_pressure_watch"
	case starveDelta > 0 && queuePressure > 0.65:
		c.holds++
		reason = "tx_descriptor_saturation"
	case activeTraffic && demanded && c.current < c.max && c.canIncrease(score, totalMBps):
		c.increaseWindow()
		decision = "increase"
		reason = "healthy_throughput"
	default:
		c.holds++
	}
	c.updateRetryBudget()

	if !c.bestScoreSeen || score > c.bestScore {
		c.bestScore = score
		c.bestScoreSeen = true
	}
	c.lastScore = score
	c.lastTxMBps = txMBps
	c.lastRxMBps = rxMBps
	c.lastUsefulRxMBps = usefulRxMBps
	c.lastResponseRate = responseRate
	c.lastRetryRatio = retryRatio
	c.lastAnswerRatio = answerRatio
	c.lastQueuePressure = queuePressure
	c.lastPendingPressure = pendingPressure
	c.lastInputBacklog = inputBacklog
	c.lastDecision = decision
	c.lastReason = reason
	c.writeTrace(now, pending, inputBacklog, packetQueueLen, decision, reason, txDelta, rxDelta, submittedDelta, retryDelta, cacheDelta)
	c.captureCounters(now)

}

func (c *adaptiveTrafficController) score() float64 {
	if !c.usefulScoring {
		switch c.goal {
		case "throughput":
			return c.ewmaTxMBps + (0.75 * c.ewmaRxMBps) + (5 * c.ewmaAnswerRatio) -
				(2.5 * c.ewmaRetryRatio) - (8 * c.ewmaQueuePressure)
		case "yield":
			return (0.4 * c.ewmaTxMBps) + (0.4 * c.ewmaRxMBps) +
				(20 * c.ewmaAnswerRatio) - (12 * c.ewmaRetryRatio) -
				(10 * c.ewmaQueuePressure)
		default:
			return c.ewmaTxMBps + (0.5 * c.ewmaRxMBps) + (10 * c.ewmaAnswerRatio) -
				(5 * c.ewmaRetryRatio) - (10 * c.ewmaQueuePressure)
		}
	}
	switch c.goal {
	case "throughput":
		return (0.70 * c.ewmaTxMBps) + (2.50 * c.ewmaUsefulRxMBps) + (0.35 * c.ewmaRxMBps) + (5 * c.ewmaAnswerRatio) -
			(2.5 * c.ewmaRetryRatio) - (8 * c.ewmaQueuePressure)
	case "yield":
		return (0.30 * c.ewmaTxMBps) + (2.75 * c.ewmaUsefulRxMBps) + (0.25 * c.ewmaRxMBps) +
			(20 * c.ewmaAnswerRatio) - (12 * c.ewmaRetryRatio) -
			(10 * c.ewmaQueuePressure)
	default:
		return (0.60 * c.ewmaTxMBps) + (2.50 * c.ewmaUsefulRxMBps) + (0.30 * c.ewmaRxMBps) + (10 * c.ewmaAnswerRatio) -
			(5 * c.ewmaRetryRatio) - (10 * c.ewmaQueuePressure)
	}
}

func (c *adaptiveTrafficController) canIncrease(score, totalMBps float64) bool {
	previousMBps := c.lastTxMBps + c.lastRxMBps
	if !c.bestScoreSeen {
		return true
	}
	switch c.goal {
	case "throughput":
		return score >= c.bestScore*0.85 ||
			totalMBps >= previousMBps*0.85 ||
			c.ewmaAnswerRatio >= c.answerLow*0.75
	case "yield":
		return score >= c.bestScore*0.95 &&
			c.ewmaRetryRatio <= c.retryHigh*0.75 &&
			c.ewmaAnswerRatio >= c.answerLow
	default:
		return score >= c.bestScore*0.90 ||
			totalMBps >= previousMBps*0.90 ||
			c.ewmaAnswerRatio >= c.answerLow
	}
}

func (c *adaptiveTrafficController) writeTrace(now time.Time, pending int, inputBacklog int, packetQueueLen int, decision string, reason string, txDelta uint64, rxDelta uint64, submittedDelta uint64, retryDelta uint64, cacheDelta uint64) {
	if c == nil || c.traceWriter == nil {
		return
	}
	entry := struct {
		Time             time.Time `json:"time"`
		Current          int       `json:"current_inflight"`
		Pending          int       `json:"pending"`
		InputBacklog     int       `json:"input_backlog"`
		PacketQueueLen   int       `json:"packet_queue_len"`
		Decision         string    `json:"decision"`
		Reason           string    `json:"reason"`
		TxBytesDelta     uint64    `json:"tx_bytes_delta"`
		RxBytesDelta     uint64    `json:"rx_bytes_delta"`
		SubmittedDelta   uint64    `json:"submitted_delta"`
		RetryDelta       uint64    `json:"retry_delta"`
		CacheDelta       uint64    `json:"cache_delta"`
		EwmaTxMBps       float64   `json:"ewma_tx_mbps"`
		EwmaRxMBps       float64   `json:"ewma_rx_mbps"`
		EwmaUsefulRxMBps float64   `json:"ewma_useful_rx_mbps"`
		EwmaRetryRatio   float64   `json:"ewma_retry_ratio"`
		EwmaAnswerRatio  float64   `json:"ewma_answer_ratio"`
		QueuePressure    float64   `json:"queue_pressure"`
		PendingPressure  float64   `json:"pending_pressure"`
		RetryLimit       int       `json:"retry_queue_limit"`
	}{
		Time:             now,
		Current:          c.current,
		Pending:          pending,
		InputBacklog:     inputBacklog,
		PacketQueueLen:   packetQueueLen,
		Decision:         decision,
		Reason:           reason,
		TxBytesDelta:     txDelta,
		RxBytesDelta:     rxDelta,
		SubmittedDelta:   submittedDelta,
		RetryDelta:       retryDelta,
		CacheDelta:       cacheDelta,
		EwmaTxMBps:       c.ewmaTxMBps,
		EwmaRxMBps:       c.ewmaRxMBps,
		EwmaUsefulRxMBps: c.ewmaUsefulRxMBps,
		EwmaRetryRatio:   c.ewmaRetryRatio,
		EwmaAnswerRatio:  c.ewmaAnswerRatio,
		QueuePressure:    c.lastQueuePressure,
		PendingPressure:  c.lastPendingPressure,
		RetryLimit:       c.RetryQueueLimit(),
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return
	}
	_, _ = c.traceWriter.Write(data)
	_ = c.traceWriter.WriteByte('\n')
}

func (c *adaptiveTrafficController) Close() {
	if c == nil {
		return
	}
	if c.traceWriter != nil {
		_ = c.traceWriter.Flush()
	}
	if c.traceFile != nil {
		_ = c.traceFile.Close()
	}
}

func (c *adaptiveTrafficController) captureCounters(now time.Time) {
	c.lastCheck = now
	c.lastTxBytes = atomic.LoadUint64(&senderSubmittedBytes)
	c.lastRxBytes = atomic.LoadUint64(&rxFrameBytesReceived)
	c.lastUsefulRxBytes = atomic.LoadUint64(&usefulRxFrameBytes)
	c.lastSubmittedPackets = atomic.LoadUint64(&senderSubmittedPackets)
	c.lastRetryPackets = atomic.LoadUint64(&retryPacketsQueued)
	c.lastCacheWrites = atomic.LoadUint64(&cacheWrites)
	c.lastDescriptorStarves = atomic.LoadUint64(&senderDescriptorStarves)
	c.lastPartialSubmissions = atomic.LoadUint64(&senderPartialSubmissions)

	dropMutex.RLock()
	c.lastBPFDrops = bpfDropCount
	c.lastUserDrops = userspaceDropCount
	dropMutex.RUnlock()
}

func (c *adaptiveTrafficController) increaseWindow() {
	step := c.increaseStep
	if c.decreases == 0 {
		if c.current > step {
			step = c.current
		}
	} else {
		proportionalStep := c.current / 4
		if proportionalStep > step {
			step = proportionalStep
		}
	}
	if step < 1 {
		step = 1
	}
	next := c.current + step
	if next > c.max {
		next = c.max
	}
	if next == c.current {
		c.holds++
		return
	}
	c.current = next
	c.increases++
}

func (c *adaptiveTrafficController) decreaseWindow(factor float64) {
	if factor <= 0 || factor >= 1 {
		factor = c.decreaseFactor
	}
	next := int(float64(c.current) * factor)
	if next >= c.current {
		next = c.current - 1
	}
	next = clampInt(next, c.min, c.max)
	if next == c.current {
		c.holds++
		return
	}
	c.current = next
	c.decreases++
}

func (c *adaptiveTrafficController) Snapshot() adaptiveControllerSnapshot {
	if c == nil {
		return adaptiveControllerSnapshot{}
	}
	return adaptiveControllerSnapshot{
		Enabled:             c.enabled,
		CurrentInFlight:     c.current,
		InitialInFlight:     c.initial,
		StartInFlight:       c.start,
		MinInFlight:         c.min,
		MaxInFlight:         c.max,
		IncreaseStep:        c.increaseStep,
		DecreaseFactor:      c.decreaseFactor,
		Interval:            c.interval.String(),
		Increases:           c.increases,
		Decreases:           c.decreases,
		Holds:               c.holds,
		QueuePressureStreak: c.queuePressureStreak,
		RetryPressureStreak: c.retryPressureStreak,
		Goal:                c.goal,
		EwmaAlpha:           c.alpha,
		UsefulScoring:       c.usefulScoring,
		DynamicRetryBudget:  c.dynamicRetryBudget,
		LastDecision:        c.lastDecision,
		LastReason:          c.lastReason,
		LastScore:           c.lastScore,
		BestScore:           c.bestScore,
		LastTxMBps:          c.lastTxMBps,
		LastRxMBps:          c.lastRxMBps,
		LastUsefulRxMBps:    c.lastUsefulRxMBps,
		LastResponseRate:    c.lastResponseRate,
		LastRetryRatio:      c.lastRetryRatio,
		LastAnswerRatio:     c.lastAnswerRatio,
		LastQueuePressure:   c.lastQueuePressure,
		LastPendingPressure: c.lastPendingPressure,
		LastInputBacklog:    c.lastInputBacklog,
		EwmaTxMBps:          c.ewmaTxMBps,
		EwmaRxMBps:          c.ewmaRxMBps,
		EwmaUsefulRxMBps:    c.ewmaUsefulRxMBps,
		EwmaRetryRatio:      c.ewmaRetryRatio,
		EwmaAnswerRatio:     c.ewmaAnswerRatio,
		EwmaQueuePressure:   c.ewmaQueuePressure,
		EwmaPendingPressure: c.ewmaPendingPressure,
		RetryQueueLimit:     c.RetryQueueLimit(),
	}
}

type txBatchController struct {
	enabled          bool
	target           int
	start            int
	min              int
	max              int
	ringCapacity     int
	coalesceDuration time.Duration
	coalesceMin      int
	alpha            float64
	ringPressureEWMA float64
	increases        uint64
	decreases        uint64
	holds            uint64
	lastReason       string

	samples             uint64
	requestedPackets    uint64
	actualPackets       uint64
	submittedPackets    uint64
	maxActual           uint64
	freeTxSlotsLast     uint64
	histogram           [len(txBatchHistogramBounds)]uint64
	coalesceWaits       uint64
	coalesceHits        uint64
	coalesceTimeouts    uint64
	coalesceNanoseconds uint64
}

type txBatchSnapshot struct {
	Enabled               bool    `json:"enabled"`
	CurrentTarget         int     `json:"current_target"`
	StartTarget           int     `json:"start_target"`
	MinTarget             int     `json:"min_target"`
	MaxTarget             int     `json:"max_target"`
	RingCapacity          int     `json:"ring_capacity"`
	Samples               uint64  `json:"samples"`
	RequestedPackets      uint64  `json:"requested_packets"`
	ActualPackets         uint64  `json:"actual_packets"`
	SubmittedPackets      uint64  `json:"submitted_packets"`
	AverageActual         float64 `json:"average_actual"`
	ActualP50             int     `json:"actual_p50"`
	ActualP95             int     `json:"actual_p95"`
	MaxActual             uint64  `json:"max_actual"`
	FreeTxSlotsLast       uint64  `json:"free_tx_slots_last"`
	RingPressureEWMA      float64 `json:"ring_pressure_ewma"`
	RetrySubmittedBytes   uint64  `json:"retry_submitted_bytes"`
	InitialSubmittedBytes uint64  `json:"initial_submitted_bytes"`
	CoalesceDuration      string  `json:"coalesce_duration"`
	CoalesceMin           int     `json:"coalesce_min"`
	CoalesceWaits         uint64  `json:"coalesce_waits"`
	CoalesceHits          uint64  `json:"coalesce_hits"`
	CoalesceTimeouts      uint64  `json:"coalesce_timeouts"`
	CoalesceNanoseconds   uint64  `json:"coalesce_nanoseconds"`
	Increases             uint64  `json:"increases"`
	Decreases             uint64  `json:"decreases"`
	Holds                 uint64  `json:"holds"`
	LastReason            string  `json:"last_reason"`
}

func newTxBatchController(config *Config, ringCapacity int) *txBatchController {
	if ringCapacity <= 0 {
		ringCapacity = 2048
	}

	maxTarget := config.TxBatchMax
	if maxTarget <= 0 {
		maxTarget = ringCapacity / 2
	}
	if maxTarget <= 0 {
		maxTarget = 1
	}
	if config.MaxBatchSize > 0 && maxTarget > config.MaxBatchSize {
		maxTarget = config.MaxBatchSize
	}
	if maxTarget > ringCapacity {
		maxTarget = ringCapacity
	}

	minTarget := config.TxBatchMin
	if minTarget <= 0 {
		minTarget = 16
	}
	if minTarget > maxTarget {
		minTarget = maxTarget
	}

	startTarget := config.TxBatchStart
	if startTarget <= 0 {
		startTarget = maxTarget / 2
		if startTarget < minTarget {
			startTarget = minTarget
		}
		if startTarget > 512 {
			startTarget = 512
		}
	}
	startTarget = clampInt(startTarget, minTarget, maxTarget)

	if !config.TxBatchAdaptive {
		staticTarget := config.MaxBatchSize
		if staticTarget <= 0 {
			staticTarget = ringCapacity
		}
		return &txBatchController{
			enabled:          false,
			target:           staticTarget,
			start:            staticTarget,
			min:              minTarget,
			max:              staticTarget,
			ringCapacity:     ringCapacity,
			coalesceDuration: config.TxCoalesceDuration,
			coalesceMin:      config.TxCoalesceMin,
			alpha:            config.AdaptiveEwmaAlpha,
			lastReason:       "static",
		}
	}

	alpha := config.AdaptiveEwmaAlpha
	if alpha <= 0 || alpha > 1 {
		alpha = 0.35
	}
	return &txBatchController{
		enabled:          true,
		target:           startTarget,
		start:            startTarget,
		min:              minTarget,
		max:              maxTarget,
		ringCapacity:     ringCapacity,
		coalesceDuration: config.TxCoalesceDuration,
		coalesceMin:      config.TxCoalesceMin,
		alpha:            alpha,
		lastReason:       "initial",
	}
}

func (c *txBatchController) DesiredBatch(packetQueueLen int, freeTxSlots int) int {
	if c == nil {
		return 1
	}
	desired := c.target
	if desired <= 0 {
		desired = 1
	}
	if packetQueueLen < desired {
		desired = packetQueueLen
	}
	if freeTxSlots < desired {
		desired = freeTxSlots
	}
	if c.enabled && c.ringCapacity > 0 {
		halfRing := c.ringCapacity / 2
		if halfRing > 0 && desired > halfRing {
			desired = halfRing
		}
	}
	if desired < 0 {
		return 0
	}
	return desired
}

func (c *txBatchController) Observe(requested int, actual int, submitted int, freeTxSlots int, queueLen int, queueCap int) {
	if c == nil {
		return
	}
	c.recordBatchMetrics(requested, actual, submitted, freeTxSlots)
	if !c.enabled {
		return
	}

	ringPressure := 0.0
	if c.ringCapacity > 0 {
		ringPressure = 1 - cappedFloat64(float64(freeTxSlots)/float64(c.ringCapacity), 0, 1)
	}
	c.ringPressureEWMA = updateEWMA(c.ringPressureEWMA, ringPressure, c.alpha)

	queuePressure := 0.0
	if queueCap > 0 {
		queuePressure = cappedFloat64(float64(queueLen)/float64(queueCap), 0, 1)
	}

	switch {
	case requested > 0 && submitted < requested:
		c.decrease(0.70, "partial_submission")
	case actual < requested && freeTxSlots > 0:
		c.holds++
		c.lastReason = "frame_pool_pressure"
	case requested > 0 && submitted == requested && requested >= c.target && c.ringPressureEWMA < 0.90:
		c.increase("healthy_ring")
	case requested > 0 && submitted == requested && queuePressure > 0.25 && c.ringPressureEWMA < 0.85:
		c.increase("queued_backlog")
	default:
		c.holds++
		c.lastReason = "steady"
	}

}

func (c *txBatchController) Coalesce(packetQueue <-chan PacketInfo, currentLen int, ctx context.Context) int {
	if c == nil || c.coalesceDuration <= 0 || c.coalesceMin <= 1 || currentLen >= c.coalesceMin {
		return currentLen
	}
	start := time.Now()
	deadline := start.Add(c.coalesceDuration)
	for currentLen < c.coalesceMin {
		select {
		case <-ctx.Done():
			return currentLen
		default:
		}
		if !time.Now().Before(deadline) {
			break
		}
		nextLen := len(packetQueue)
		if nextLen > currentLen {
			currentLen = nextLen
			continue
		}
		runtime.Gosched()
	}
	c.coalesceWaits++
	c.coalesceNanoseconds += uint64(time.Since(start).Nanoseconds())
	if currentLen >= c.coalesceMin {
		c.coalesceHits++
	} else {
		c.coalesceTimeouts++
	}
	return currentLen
}

func (c *txBatchController) RecordStarve(queueLen int, queueCap int) {
	if c == nil {
		return
	}
	c.recordBatchMetrics(0, 0, 0, 0)
	if !c.enabled {
		return
	}
	c.ringPressureEWMA = updateEWMA(c.ringPressureEWMA, 1, c.alpha)
	if queueLen > 0 {
		c.decrease(0.75, "descriptor_starve")
	} else {
		c.holds++
		c.lastReason = "descriptor_starve_idle"
	}
}

func (c *txBatchController) increase(reason string) {
	step := c.target / 8
	if step < 8 {
		step = 8
	}
	next := c.target + step
	if next > c.max {
		next = c.max
	}
	if next == c.target {
		c.holds++
		c.lastReason = reason
		return
	}
	c.target = next
	c.increases++
	c.lastReason = reason
}

func (c *txBatchController) decrease(factor float64, reason string) {
	if factor <= 0 || factor >= 1 {
		factor = 0.50
	}
	next := int(float64(c.target) * factor)
	if next >= c.target {
		next = c.target - 1
	}
	next = clampInt(next, c.min, c.max)
	if next == c.target {
		c.holds++
		c.lastReason = reason
		return
	}
	c.target = next
	c.decreases++
	c.lastReason = reason
}

func cappedFloat64(value, minValue, maxValue float64) float64 {
	if value < minValue {
		return minValue
	}
	if value > maxValue {
		return maxValue
	}
	return value
}

func publishTxBatchController(c *txBatchController) {
	if c == nil {
		return
	}
	atomic.StoreUint64(&senderBatchTarget, uint64(maxInt(c.target, 0)))
	atomic.StoreUint64(&senderBatchStart, uint64(maxInt(c.start, 0)))
	atomic.StoreUint64(&senderBatchMin, uint64(maxInt(c.min, 0)))
	atomic.StoreUint64(&senderBatchMax, uint64(maxInt(c.max, 0)))
	atomic.StoreUint64(&senderBatchRingCapacity, uint64(maxInt(c.ringCapacity, 0)))
	atomic.StoreUint64(&senderCoalesceDurationNanos, uint64(maxInt64(c.coalesceDuration.Nanoseconds(), 0)))
	atomic.StoreUint64(&senderCoalesceMin, uint64(maxInt(c.coalesceMin, 0)))
	if c.enabled {
		atomic.StoreUint64(&senderBatchEnabled, 1)
	} else {
		atomic.StoreUint64(&senderBatchEnabled, 0)
	}
	atomic.StoreUint64(&senderBatchIncreases, c.increases)
	atomic.StoreUint64(&senderBatchDecreases, c.decreases)
	atomic.StoreUint64(&senderBatchHolds, c.holds)
	atomic.StoreUint64(&senderRingPressureEWMABits, math.Float64bits(c.ringPressureEWMA))
	senderBatchLastReason.Store(c.lastReason)
}

func publishTxBatchMetrics(c *txBatchController) {
	if c == nil {
		return
	}
	publishTxBatchController(c)
	atomic.StoreUint64(&senderBatchSamples, c.samples)
	atomic.StoreUint64(&senderBatchRequestedPackets, c.requestedPackets)
	atomic.StoreUint64(&senderBatchActualPackets, c.actualPackets)
	atomic.StoreUint64(&senderBatchSubmittedPackets, c.submittedPackets)
	atomic.StoreUint64(&senderBatchMaxActual, c.maxActual)
	atomic.StoreUint64(&senderFreeTxSlotsLast, c.freeTxSlotsLast)
	atomic.StoreUint64(&senderCoalesceWaits, c.coalesceWaits)
	atomic.StoreUint64(&senderCoalesceHits, c.coalesceHits)
	atomic.StoreUint64(&senderCoalesceTimeouts, c.coalesceTimeouts)
	atomic.StoreUint64(&senderCoalesceNanoseconds, c.coalesceNanoseconds)
	for i := range txBatchHistogram {
		atomic.StoreUint64(&txBatchHistogram[i], c.histogram[i])
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

var receivedPackets uint64
var totalDomainsProcessed uint64
var totalUniqueDomains uint64
var respondedDomainsCount uint64
var dnsPayloadBytesReceived uint64
var rxFrameBytesReceived uint64
var usefulRxFrameBytes uint64
var ringbufRecordsRead uint64
var ringbufBytesRead uint64
var ringbufMalformedRecords uint64
var ringbufNameParseFailures uint64
var cacheWrites uint64
var initialPacketsQueued uint64
var retryPacketsQueued uint64
var packetPreparationErrors uint64
var senderPolls uint64
var senderPollErrors uint64
var senderCompletions uint64
var senderDescriptorStarves uint64
var senderSubmittedPackets uint64
var senderSubmittedBytes uint64
var senderInitialSubmittedBytes uint64
var senderRetrySubmittedBytes uint64
var senderPartialSubmissions uint64
var senderBatchSamples uint64
var senderBatchRequestedPackets uint64
var senderBatchActualPackets uint64
var senderBatchSubmittedPackets uint64
var senderBatchMaxActual uint64
var senderBatchTarget uint64
var senderBatchStart uint64
var senderBatchMin uint64
var senderBatchMax uint64
var senderBatchRingCapacity uint64
var senderBatchEnabled uint64
var senderFreeTxSlotsLast uint64
var senderRingPressureEWMABits uint64
var senderBatchIncreases uint64
var senderBatchDecreases uint64
var senderBatchHolds uint64
var senderCoalesceWaits uint64
var senderCoalesceHits uint64
var senderCoalesceTimeouts uint64
var senderCoalesceNanoseconds uint64
var senderCoalesceDurationNanos uint64
var senderCoalesceMin uint64
var responseNotificationsQueued uint64
var responseNotificationsDropped uint64
var responseNotificationsProcessed uint64
var retryDeadlinesScheduled uint64
var retryDeadlinesPopped uint64
var retryDeadlinesStale uint64
var retryDeadlineCacheHits uint64

var packetQueueHighWater atomic.Int64
var senderBatchLastReason atomic.Value

var txBatchHistogramBounds = [...]int{1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536}
var txBatchHistogram [len(txBatchHistogramBounds)]uint64

func (c *txBatchController) recordBatchMetrics(requested int, actual int, submitted int, freeTxSlots int) {
	if c == nil {
		return
	}
	if freeTxSlots >= 0 {
		c.freeTxSlotsLast = uint64(freeTxSlots)
	}
	if requested > 0 {
		c.requestedPackets += uint64(requested)
	}
	if submitted > 0 {
		c.submittedPackets += uint64(submitted)
	}
	if actual <= 0 {
		return
	}
	c.samples++
	c.actualPackets += uint64(actual)
	if uint64(actual) > c.maxActual {
		c.maxActual = uint64(actual)
	}
	bucket := len(txBatchHistogramBounds) - 1
	for i, bound := range txBatchHistogramBounds {
		if actual <= bound {
			bucket = i
			break
		}
	}
	c.histogram[bucket]++
}

func txBatchPercentile(percentile float64) int {
	samples := atomic.LoadUint64(&senderBatchSamples)
	if samples == 0 {
		return 0
	}
	if percentile <= 0 {
		percentile = 0.50
	}
	if percentile > 1 {
		percentile = 1
	}
	target := uint64(math.Ceil(float64(samples) * percentile))
	if target == 0 {
		target = 1
	}
	var cumulative uint64
	for i, bound := range txBatchHistogramBounds {
		cumulative += atomic.LoadUint64(&txBatchHistogram[i])
		if cumulative >= target {
			return bound
		}
	}
	return txBatchHistogramBounds[len(txBatchHistogramBounds)-1]
}

func txBatchMetricsSnapshot() txBatchSnapshot {
	samples := atomic.LoadUint64(&senderBatchSamples)
	actualPackets := atomic.LoadUint64(&senderBatchActualPackets)
	averageActual := 0.0
	if samples > 0 {
		averageActual = float64(actualPackets) / float64(samples)
	}
	lastReason := ""
	if value := senderBatchLastReason.Load(); value != nil {
		if reason, ok := value.(string); ok {
			lastReason = reason
		}
	}
	return txBatchSnapshot{
		Enabled:               atomic.LoadUint64(&senderBatchEnabled) != 0,
		CurrentTarget:         int(atomic.LoadUint64(&senderBatchTarget)),
		StartTarget:           int(atomic.LoadUint64(&senderBatchStart)),
		MinTarget:             int(atomic.LoadUint64(&senderBatchMin)),
		MaxTarget:             int(atomic.LoadUint64(&senderBatchMax)),
		RingCapacity:          int(atomic.LoadUint64(&senderBatchRingCapacity)),
		Samples:               samples,
		RequestedPackets:      atomic.LoadUint64(&senderBatchRequestedPackets),
		ActualPackets:         actualPackets,
		SubmittedPackets:      atomic.LoadUint64(&senderBatchSubmittedPackets),
		AverageActual:         averageActual,
		ActualP50:             txBatchPercentile(0.50),
		ActualP95:             txBatchPercentile(0.95),
		MaxActual:             atomic.LoadUint64(&senderBatchMaxActual),
		FreeTxSlotsLast:       atomic.LoadUint64(&senderFreeTxSlotsLast),
		RingPressureEWMA:      math.Float64frombits(atomic.LoadUint64(&senderRingPressureEWMABits)),
		RetrySubmittedBytes:   atomic.LoadUint64(&senderRetrySubmittedBytes),
		InitialSubmittedBytes: atomic.LoadUint64(&senderInitialSubmittedBytes),
		CoalesceDuration:      time.Duration(atomic.LoadUint64(&senderCoalesceDurationNanos)).String(),
		CoalesceMin:           int(atomic.LoadUint64(&senderCoalesceMin)),
		CoalesceWaits:         atomic.LoadUint64(&senderCoalesceWaits),
		CoalesceHits:          atomic.LoadUint64(&senderCoalesceHits),
		CoalesceTimeouts:      atomic.LoadUint64(&senderCoalesceTimeouts),
		CoalesceNanoseconds:   atomic.LoadUint64(&senderCoalesceNanoseconds),
		Increases:             atomic.LoadUint64(&senderBatchIncreases),
		Decreases:             atomic.LoadUint64(&senderBatchDecreases),
		Holds:                 atomic.LoadUint64(&senderBatchHolds),
		LastReason:            lastReason,
	}
}

// Add new metrics for retry tracking
var domainsRequiringRetries uint64
var totalRetryAttempts uint64
var firstAttemptSuccesses uint64
var retryDeadlinesDeferred uint64

type ResponseEvent struct {
	FQDN       string
	ResolverIP [4]byte
}

type responseSink struct {
	ch chan<- ResponseEvent
}

var activeResponseSink atomic.Pointer[responseSink]

func setResponseSink(ch chan<- ResponseEvent) {
	activeResponseSink.Store(&responseSink{ch: ch})
}

func clearResponseSink() {
	activeResponseSink.Store(nil)
}

func notifyResponse(fqdn string, resolverIP [4]byte) {
	sink := activeResponseSink.Load()
	if sink == nil {
		return
	}
	select {
	case sink.ch <- ResponseEvent{FQDN: fqdn, ResolverIP: resolverIP}:
		atomic.AddUint64(&responseNotificationsQueued, 1)
	default:
		atomic.AddUint64(&responseNotificationsDropped, 1)
	}
}

func readDomainsFromFile(filename string) ([]string, error) {
	if filename == "" {
		return nil, fmt.Errorf("filename cannot be empty")
	}

	// Read the entire file content into memory
	contentBytes, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("error reading file '%s': %w", filename, err)
	}

	content := string(contentBytes)
	lines := strings.Split(content, "\n")

	// Pre-allocate slice with a reasonable capacity estimate if possible,
	// although len(lines) might overestimate significantly due to comments/blanks.
	// Starting with 0 capacity is safe and often performant enough.
	items := make([]string, 0)

	for _, line := range lines {
		trimmedLine := strings.TrimSpace(line)
		if trimmedLine != "" && !strings.HasPrefix(trimmedLine, "#") {
			items = append(items, trimmedLine)
		}
	}

	if len(items) == 0 {
		// Check if the file was completely empty or only contained comments/whitespace
		if len(contentBytes) == 0 {
			return nil, fmt.Errorf("file '%s' is empty", filename)
		}
		return nil, fmt.Errorf("no valid, non-comment items found in file '%s'", filename)
	}

	return items, nil
}

type domainSource struct {
	filename string
	domains  []string
}

func (s domainSource) stream(domainChan chan<- string) {
	if s.filename != "" {
		streamDomainsFromFile(s.filename, domainChan)
		return
	}
	defer close(domainChan)
	for _, domain := range s.domains {
		domain = strings.TrimSpace(domain)
		if domain != "" {
			domainChan <- domain
		}
	}
}

func streamDomainsFromFile(filename string, domainChan chan<- string) {
	defer close(domainChan)

	file, err := os.Open(filename)
	if err != nil {
		appLogger.Fatal("Error opening domain file '%s' for streaming: %v", filename, err)
		return
	}
	defer file.Close()

	const maxChunkSize = 4 * 1024 * 1024 // 4MB chunks
	reader := bufio.NewReaderSize(file, maxChunkSize)
	var remainder []byte

	for {
		chunk := make([]byte, maxChunkSize)
		bytesRead, readErr := reader.Read(chunk)

		if bytesRead > 0 {
			// Prepend remainder from the previous chunk to form the current working data.
			currentData := append(remainder, chunk[:bytesRead]...)
			lastNewline := bytes.LastIndexByte(currentData, '\n')

			if lastNewline != -1 {
				// Process all complete lines found in the current data.
				lines := bytes.Split(currentData[:lastNewline], []byte{'\n'})
				for _, line := range lines {
					trimmed := bytes.TrimSpace(line)
					if len(trimmed) > 0 {
						domainChan <- string(trimmed)
					}
				}
				// Save the potentially incomplete line after the last newline for the next iteration.
				// A copy is made to prevent aliasing the chunk buffer.
				newRemainder := make([]byte, len(currentData)-lastNewline-1)
				copy(newRemainder, currentData[lastNewline+1:])
				remainder = newRemainder
			} else {
				// No newline was found in the entire chunk, so the whole thing is a remainder.
				// A copy is made to prevent aliasing the chunk buffer.
				newRemainder := make([]byte, len(currentData))
				copy(newRemainder, currentData)
				remainder = newRemainder
			}
		}

		if readErr == io.EOF {
			// The file has been fully read. Process the final remainder, which contains
			// the last line if the file didn't end with a newline.
			if len(remainder) > 0 {
				trimmed := bytes.TrimSpace(remainder)
				if len(trimmed) > 0 {
					domainChan <- string(trimmed)
				}
			}
			break // Exit the loop
		}

		if readErr != nil {
			appLogger.Warn("Error reading chunk from domain file: %v", readErr)
			break // Exit on other errors
		}
	}
}

func checksum(buf []byte) uint16 {
	return checksumFromSum(addChecksumBytes(0, buf))
}

func addChecksumBytes(sum uint32, buf []byte) uint32 {
	for ; len(buf) >= 2; buf = buf[2:] {
		sum += uint32(buf[0])<<8 | uint32(buf[1])
	}
	if len(buf) > 0 {
		sum += uint32(buf[0]) << 8
	}
	return sum
}

func checksumFromSum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}

func createPacketTemplate(srcIP net.IP, srcMAC, dstMAC net.HardwareAddr, config *Config) ([]byte, error) {
	srcIP4 := srcIP.To4()
	if srcIP4 == nil {
		return nil, fmt.Errorf("source IP must be IPv4: %s", srcIP)
	}
	if len(srcMAC) != 6 {
		return nil, fmt.Errorf("source MAC must be 6 bytes")
	}
	if len(dstMAC) != 6 {
		return nil, fmt.Errorf("destination MAC must be 6 bytes")
	}

	packet := make([]byte, 14+20+8)
	copy(packet[0:6], dstMAC)
	copy(packet[6:12], srcMAC)
	binary.BigEndian.PutUint16(packet[12:14], 0x0800)

	ipHeader := packet[14:34]
	ipHeader[0] = 0x45
	ipHeader[8] = 64
	ipHeader[9] = 17
	binary.BigEndian.PutUint16(ipHeader[6:8], 0x4000)
	copy(ipHeader[12:16], srcIP4)

	udpHeader := packet[34:42]
	binary.BigEndian.PutUint16(udpHeader[2:4], 53)

	return packet, nil
}

func writeDNSName(dst []byte, offset int, fqdn string) (int, error) {
	if fqdn == "" {
		return 0, fmt.Errorf("domain name cannot be empty")
	}
	if fqdn == "." {
		dst[offset] = 0
		return offset + 1, nil
	}

	startOffset := offset
	labelStart := 0
	wroteLabel := false

	for i := 0; i < len(fqdn); i++ {
		if fqdn[i] != '.' {
			continue
		}

		labelLen := i - labelStart
		if labelLen == 0 {
			if i == len(fqdn)-1 && wroteLabel {
				labelStart = i + 1
				break
			}
			return 0, fmt.Errorf("domain %q contains an empty label", fqdn)
		}
		if labelLen > 63 {
			return 0, fmt.Errorf("domain %q contains a label longer than 63 bytes", fqdn)
		}

		dst[offset] = byte(labelLen)
		offset++
		copy(dst[offset:offset+labelLen], fqdn[labelStart:i])
		offset += labelLen
		labelStart = i + 1
		wroteLabel = true
	}

	if labelStart < len(fqdn) {
		labelLen := len(fqdn) - labelStart
		if labelLen > 63 {
			return 0, fmt.Errorf("domain %q contains a label longer than 63 bytes", fqdn)
		}
		dst[offset] = byte(labelLen)
		offset++
		copy(dst[offset:offset+labelLen], fqdn[labelStart:])
		offset += labelLen
		wroteLabel = true
	}

	if !wroteLabel {
		return 0, fmt.Errorf("domain %q does not contain a valid label", fqdn)
	}

	if offset-startOffset+1 > 255 {
		return 0, fmt.Errorf("domain %q exceeds the 255-byte DNS wire limit", fqdn)
	}

	dst[offset] = 0
	return offset + 1, nil
}

func udpIPv4Checksum(ipHeader, udpPacket []byte, udpLen uint16) uint16 {
	sum := uint32(0)
	sum = addChecksumBytes(sum, ipHeader[12:20])
	sum += uint32(17)
	sum += uint32(udpLen)
	sum = addChecksumBytes(sum, udpPacket)

	udpChecksum := checksumFromSum(sum)
	if udpChecksum == 0 {
		return 0xffff
	}
	return udpChecksum
}

type resolverChoice struct {
	Index   int
	IP      [4]byte
	Address string
}

type resolverState struct {
	ip                  [4]byte
	address             string
	sent                uint64
	answered            uint64
	timeouts            uint64
	inFlight            int64
	consecutiveFailures uint32
	cooldownUntil       time.Time
	ewmaRTTNanos        float64
	rttVarianceNanos    float64
	ewmaSuccess         float64
}

type resolverStatsSnapshot struct {
	Index                    int     `json:"index"`
	Address                  string  `json:"address"`
	Sent                     uint64  `json:"sent"`
	Answered                 uint64  `json:"answered"`
	Timeouts                 uint64  `json:"timeouts"`
	InFlight                 int64   `json:"in_flight"`
	ConsecutiveFailures      uint32  `json:"consecutive_failures"`
	SuccessRate              float64 `json:"success_rate"`
	EwmaSuccess              float64 `json:"ewma_success"`
	EwmaRTTMilliseconds      float64 `json:"ewma_rtt_ms"`
	RTTStddevMilliseconds    float64 `json:"rtt_stddev_ms"`
	RetryTimeoutMilliseconds float64 `json:"retry_timeout_ms"`
}

type resolverSummarySnapshot struct {
	SelectionEntropy           float64
	NormalizedSelectionEntropy float64
	ResolversWithAnswers       int
	ResolversInCooldown        int
	ResolverUCBScale           float64
}

type resolverTracker struct {
	states           []resolverState
	indexByIP        map[[4]byte]int
	adaptive         bool
	alpha            float64
	goal             string
	dynamicRetry     bool
	retryVariance    bool
	resolverUCB      bool
	resolverUCBScale float64
	minRetry         time.Duration
	maxRetry         time.Duration
	retryRTTScale    float64
	selectionPower   int
	totalInFlight    int64
	totalSelections  uint64
}

func newResolverTracker(config *Config) *resolverTracker {
	states := make([]resolverState, len(config.nameserverIPs))
	indexByIP := make(map[[4]byte]int, len(config.nameserverIPs))
	for i, ip := range config.nameserverIPs {
		states[i] = resolverState{
			ip:          ip,
			address:     config.Nameservers[i],
			ewmaSuccess: 0.50,
		}
		indexByIP[ip] = i
	}

	alpha := config.AdaptiveEwmaAlpha
	if alpha <= 0 || alpha > 1 {
		alpha = 0.35
	}
	power := 4
	if config.AdaptiveGoal == "yield" {
		power = 6
	}
	ucbScale := resolverPoolExplorationScale(len(states))
	return &resolverTracker{
		states:           states,
		indexByIP:        indexByIP,
		adaptive:         config.AdaptiveTraffic,
		alpha:            alpha,
		goal:             config.AdaptiveGoal,
		dynamicRetry:     config.AdaptiveTraffic && config.AdaptiveDynamicRetry,
		retryVariance:    config.AdaptiveRetryVariance,
		resolverUCB:      config.AdaptiveResolverUCB,
		resolverUCBScale: ucbScale,
		minRetry:         config.AdaptiveMinRetry,
		maxRetry:         config.AdaptiveMaxRetry,
		retryRTTScale:    config.AdaptiveRetryRttScale,
		selectionPower:   power,
	}
}

func resolverPoolExplorationScale(count int) float64 {
	if count <= 1 {
		return 0
	}
	scale := math.Log(float64(count)) / math.Log(4096)
	return cappedFloat64(scale, 0.20, 1.0)
}

func (rt *resolverTracker) Select(rng *rand.Rand, avoidIndex int, retry bool, now time.Time) (resolverChoice, bool) {
	if rt == nil || len(rt.states) == 0 {
		return resolverChoice{}, false
	}
	if !rt.adaptive {
		index := rng.Intn(len(rt.states))
		state := &rt.states[index]
		return resolverChoice{Index: index, IP: state.ip, Address: state.address}, true
	}

	bestIndex := -1
	bestScore := math.Inf(-1)
	tries := rt.selectionPower
	if tries < 2 {
		tries = 2
	}
	if tries > len(rt.states) {
		tries = len(rt.states)
	}

	for i := 0; i < tries; i++ {
		index := rng.Intn(len(rt.states))
		if len(rt.states) > 1 && index == avoidIndex {
			continue
		}
		score := rt.score(index, retry, now)
		if score > bestScore {
			bestScore = score
			bestIndex = index
		}
	}
	if bestIndex < 0 {
		bestIndex = rt.lowestPressureIndex(avoidIndex, now, true)
	}
	if bestIndex < 0 {
		bestIndex = rt.lowestPressureIndex(avoidIndex, now, false)
	}
	if bestIndex < 0 {
		bestIndex = rng.Intn(len(rt.states))
	}
	state := &rt.states[bestIndex]
	return resolverChoice{Index: bestIndex, IP: state.ip, Address: state.address}, true
}

func (rt *resolverTracker) lowestPressureIndex(avoidIndex int, now time.Time, honorCooldown bool) int {
	bestIndex := -1
	bestInFlight := int64(0)
	for i := range rt.states {
		if len(rt.states) > 1 && i == avoidIndex {
			continue
		}
		state := &rt.states[i]
		if honorCooldown && now.Before(state.cooldownUntil) {
			continue
		}
		if bestIndex < 0 || state.inFlight < bestInFlight {
			bestIndex = i
			bestInFlight = state.inFlight
		}
	}
	return bestIndex
}

func (rt *resolverTracker) score(index int, retry bool, now time.Time) float64 {
	state := &rt.states[index]
	if now.Before(state.cooldownUntil) {
		return math.Inf(-1)
	}

	totalFinished := state.answered + state.timeouts
	successRate := 0.50
	if totalFinished > 0 {
		successRate = float64(state.answered) / float64(totalFinished)
	}

	ewmaSuccess := state.ewmaSuccess
	if ewmaSuccess == 0 {
		ewmaSuccess = successRate
	}

	rttPenalty := 0.0
	if state.ewmaRTTNanos > 0 {
		rttPenalty = math.Min(2.5, state.ewmaRTTNanos/float64(time.Second))
	}

	averageInFlight := float64(rt.totalInFlight) / float64(len(rt.states))
	if averageInFlight < 1 {
		averageInFlight = 1
	}
	inFlightRatio := float64(maxInt64(state.inFlight, 0)) / averageInFlight
	inFlightPenalty := math.Log1p(float64(maxInt64(state.inFlight, 0))) * 0.015
	if inFlightRatio > 1.5 {
		inFlightPenalty += (inFlightRatio - 1.5) * 0.10
	}
	totalSelections := rt.totalSelections
	if totalSelections == 0 {
		totalSelections = uint64(len(rt.states)) + 1
	}
	explorationBonus := 0.35 / math.Sqrt(float64(state.sent)+1)
	explorationWeight := 1.0
	if rt.resolverUCB {
		explorationBonus = math.Sqrt(math.Log(float64(totalSelections)+1) / float64(state.sent+1))
		switch rt.goal {
		case "throughput":
			explorationWeight = 0.20
		case "yield":
			explorationWeight = 0.35
		default:
			explorationWeight = 0.25
		}
		explorationWeight *= rt.resolverUCBScale
	}
	failurePenalty := float64(state.consecutiveFailures) * 0.15
	if retry {
		failurePenalty *= 1.5
	}

	switch rt.goal {
	case "throughput":
		return (2.5 * ewmaSuccess) + (1.5 * successRate) + (explorationWeight * explorationBonus) - (0.5 * rttPenalty) - inFlightPenalty - (0.5 * failurePenalty)
	case "yield":
		return (4.0 * ewmaSuccess) + (3.0 * successRate) + (explorationWeight * explorationBonus) - rttPenalty - inFlightPenalty - failurePenalty
	default:
		return (3.0 * ewmaSuccess) + (2.0 * successRate) + (explorationWeight * explorationBonus) - (0.75 * rttPenalty) - inFlightPenalty - failurePenalty
	}
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func updateEWMA(current, sample, alpha float64) float64 {
	if current == 0 {
		return sample
	}
	return (alpha * sample) + ((1 - alpha) * current)
}

func (rt *resolverTracker) RecordSent(index int) {
	if rt == nil || index < 0 || index >= len(rt.states) {
		return
	}
	state := &rt.states[index]
	state.sent++
	state.inFlight++
	rt.totalInFlight++
	rt.totalSelections++
}

func (rt *resolverTracker) RecordAnswer(index int, rtt time.Duration) {
	if rt == nil || index < 0 || index >= len(rt.states) {
		return
	}
	state := &rt.states[index]
	state.answered++
	if state.inFlight > 0 {
		state.inFlight--
		if rt.totalInFlight > 0 {
			rt.totalInFlight--
		}
	}
	state.consecutiveFailures = 0
	state.cooldownUntil = time.Time{}
	state.ewmaSuccess = updateEWMA(state.ewmaSuccess, 1, rt.alpha)
	if rtt > 0 {
		sample := float64(rtt.Nanoseconds())
		if state.ewmaRTTNanos > 0 {
			delta := sample - state.ewmaRTTNanos
			state.rttVarianceNanos = updateEWMA(state.rttVarianceNanos, delta*delta, rt.alpha)
		}
		state.ewmaRTTNanos = updateEWMA(state.ewmaRTTNanos, sample, rt.alpha)
	}
}

func (rt *resolverTracker) RecordTimeout(index int, now time.Time) {
	if rt == nil || index < 0 || index >= len(rt.states) {
		return
	}
	state := &rt.states[index]
	state.timeouts++
	if state.inFlight > 0 {
		state.inFlight--
		if rt.totalInFlight > 0 {
			rt.totalInFlight--
		}
	}
	state.consecutiveFailures++
	state.ewmaSuccess = updateEWMA(state.ewmaSuccess, 0, rt.alpha)
	if rt.adaptive && state.consecutiveFailures >= 3 {
		multiplier := time.Duration(state.consecutiveFailures * state.consecutiveFailures)
		cooldown := multiplier * 25 * time.Millisecond
		if cooldown > 2*time.Second {
			cooldown = 2 * time.Second
		}
		state.cooldownUntil = now.Add(cooldown)
	}
}

func (rt *resolverTracker) IndexForIP(ip [4]byte) (int, bool) {
	if rt == nil {
		return -1, false
	}
	index, ok := rt.indexByIP[ip]
	return index, ok
}

func (rt *resolverTracker) RetryTimeout(index int, fallback time.Duration) time.Duration {
	if rt == nil || !rt.dynamicRetry || index < 0 || index >= len(rt.states) {
		return fallback
	}
	state := &rt.states[index]
	if state.ewmaRTTNanos <= 0 {
		return fallback
	}
	timeoutNanos := state.ewmaRTTNanos * rt.retryRTTScale
	if rt.retryVariance && state.rttVarianceNanos > 0 {
		varianceBound := state.ewmaRTTNanos + (2 * math.Sqrt(state.rttVarianceNanos))
		if varianceBound > timeoutNanos {
			timeoutNanos = varianceBound
		}
	}
	timeout := time.Duration(timeoutNanos)
	if timeout < rt.minRetry {
		return rt.minRetry
	}
	if timeout > rt.maxRetry {
		return rt.maxRetry
	}
	return timeout
}

func (rt *resolverTracker) Summary() resolverSummarySnapshot {
	if rt == nil || len(rt.states) == 0 {
		return resolverSummarySnapshot{}
	}
	var entropy float64
	var totalSent uint64
	resolversWithAnswers := 0
	resolversInCooldown := 0
	now := time.Now()
	for i := range rt.states {
		state := &rt.states[i]
		totalSent += state.sent
		if state.answered > 0 {
			resolversWithAnswers++
		}
		if now.Before(state.cooldownUntil) {
			resolversInCooldown++
		}
	}
	if totalSent > 0 {
		for i := range rt.states {
			state := &rt.states[i]
			if state.sent == 0 {
				continue
			}
			p := float64(state.sent) / float64(totalSent)
			entropy -= p * math.Log(p)
		}
	}
	normalizedEntropy := 0.0
	if len(rt.states) > 1 {
		normalizedEntropy = entropy / math.Log(float64(len(rt.states)))
	}
	return resolverSummarySnapshot{
		SelectionEntropy:           entropy,
		NormalizedSelectionEntropy: normalizedEntropy,
		ResolversWithAnswers:       resolversWithAnswers,
		ResolversInCooldown:        resolversInCooldown,
		ResolverUCBScale:           rt.resolverUCBScale,
	}
}

func (rt *resolverTracker) Snapshot(limit int) []resolverStatsSnapshot {
	if rt == nil || limit <= 0 {
		return nil
	}
	stats := make([]resolverStatsSnapshot, 0, len(rt.states))
	for i := range rt.states {
		state := &rt.states[i]
		totalFinished := state.answered + state.timeouts
		successRate := 0.0
		if totalFinished > 0 {
			successRate = float64(state.answered) / float64(totalFinished)
		}
		stats = append(stats, resolverStatsSnapshot{
			Index:                    i,
			Address:                  state.address,
			Sent:                     state.sent,
			Answered:                 state.answered,
			Timeouts:                 state.timeouts,
			InFlight:                 state.inFlight,
			ConsecutiveFailures:      state.consecutiveFailures,
			SuccessRate:              successRate,
			EwmaSuccess:              state.ewmaSuccess,
			EwmaRTTMilliseconds:      state.ewmaRTTNanos / float64(time.Millisecond),
			RTTStddevMilliseconds:    math.Sqrt(state.rttVarianceNanos) / float64(time.Millisecond),
			RetryTimeoutMilliseconds: float64(rt.RetryTimeout(i, rt.maxRetry)) / float64(time.Millisecond),
		})
	}
	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Answered == stats[j].Answered {
			if stats[i].Sent == stats[j].Sent {
				return stats[i].SuccessRate > stats[j].SuccessRate
			}
			return stats[i].Sent > stats[j].Sent
		}
		return stats[i].Answered > stats[j].Answered
	})
	if len(stats) > limit {
		stats = stats[:limit]
	}
	return stats
}

func buildDNSQueryPayload(fqdn string, qtype uint16, dnsID uint16, recursionDesired bool, udpSize uint16) ([]byte, error) {
	maxPayloadLen := 12 + len(fqdn) + 2 + 4 + 11
	payload := make([]byte, maxPayloadLen)

	binary.BigEndian.PutUint16(payload[0:2], dnsID)
	flags := uint16(0)
	if recursionDesired {
		flags |= 0x0100
	} else {
		flags |= 0x0010
	}
	binary.BigEndian.PutUint16(payload[2:4], flags)
	binary.BigEndian.PutUint16(payload[4:6], 1)
	binary.BigEndian.PutUint16(payload[10:12], 1)

	qnameEnd, err := writeDNSName(payload, 12, fqdn)
	if err != nil {
		atomic.AddUint64(&packetPreparationErrors, 1)
		return nil, err
	}
	binary.BigEndian.PutUint16(payload[qnameEnd:qnameEnd+2], qtype)
	binary.BigEndian.PutUint16(payload[qnameEnd+2:qnameEnd+4], dns.ClassINET)

	optOffset := qnameEnd + 4
	payload[optOffset] = 0
	binary.BigEndian.PutUint16(payload[optOffset+1:optOffset+3], dns.TypeOPT)
	binary.BigEndian.PutUint16(payload[optOffset+3:optOffset+5], udpSize)
	binary.BigEndian.PutUint32(payload[optOffset+5:optOffset+9], 0)
	binary.BigEndian.PutUint16(payload[optOffset+9:optOffset+11], 0)

	return payload[:optOffset+11], nil
}

func preparePacketWithDNSPayload(packetTemplate []byte, dnsPayload []byte, nameserverIP4 [4]byte, srcPort uint16, ipID uint16) []byte {
	return preparePacketWithDNSPayloadID(packetTemplate, dnsPayload, nameserverIP4, srcPort, ipID, 0, false)
}

func preparePacketWithDNSPayloadID(packetTemplate []byte, dnsPayload []byte, nameserverIP4 [4]byte, srcPort uint16, ipID uint16, dnsID uint16, rewriteDNSID bool) []byte {
	packet := make([]byte, len(packetTemplate)+len(dnsPayload))
	writePacketWithDNSPayloadID(packet, packetTemplate, dnsPayload, nameserverIP4, srcPort, ipID, dnsID, rewriteDNSID)
	return packet
}

func prepareReusablePacketWithDNSPayloadID(packetTemplate []byte, dnsPayload []byte, nameserverIP4 [4]byte, srcPort uint16, ipID uint16, dnsID uint16, rewriteDNSID bool) []byte {
	packet := acquirePacketByteBuffer(len(packetTemplate) + len(dnsPayload))
	writePacketWithDNSPayloadID(packet, packetTemplate, dnsPayload, nameserverIP4, srcPort, ipID, dnsID, rewriteDNSID)
	return packet
}

func writePacketWithDNSPayloadID(packet []byte, packetTemplate []byte, dnsPayload []byte, nameserverIP4 [4]byte, srcPort uint16, ipID uint16, dnsID uint16, rewriteDNSID bool) {
	copy(packet, packetTemplate)
	copy(packet[len(packetTemplate):], dnsPayload)
	if rewriteDNSID {
		binary.BigEndian.PutUint16(packet[len(packetTemplate):len(packetTemplate)+2], dnsID)
	}

	ipHeader := packet[14:34]
	udpHeader := packet[34:42]
	ipTotalLen := uint16(20 + 8 + len(dnsPayload))
	udpTotalLen := uint16(8 + len(dnsPayload))
	binary.BigEndian.PutUint16(ipHeader[2:4], ipTotalLen)
	binary.BigEndian.PutUint16(udpHeader[4:6], udpTotalLen)
	binary.BigEndian.PutUint16(ipHeader[4:6], ipID)
	copy(ipHeader[16:20], nameserverIP4[:])
	binary.BigEndian.PutUint16(udpHeader[0:2], srcPort)

	ipHeader[10] = 0
	ipHeader[11] = 0
	udpHeader[6] = 0
	udpHeader[7] = 0
	binary.BigEndian.PutUint16(ipHeader[10:12], checksum(ipHeader))
	binary.BigEndian.PutUint16(udpHeader[6:8], udpIPv4Checksum(ipHeader, packet[34:], udpTotalLen))
}

func prepareSinglePacket(packetTemplate []byte, fqdn string, nameserverIP4 [4]byte, rng *rand.Rand) ([]byte, error) {
	var timingStart time.Time
	if performanceEnabled.Load() {
		timingStart = time.Now()
	}

	dnsID := uint16(rng.Intn(65536))
	srcPort := uint16(1024 + rng.Intn(65536-1024))
	ipID := uint16(rng.Intn(65536))
	dnsPayload, err := buildDNSQueryPayload(fqdn, dns.TypeA, dnsID, true, 4096)
	if err != nil {
		return nil, err
	}
	packet := preparePacketWithDNSPayload(packetTemplate, dnsPayload, nameserverIP4, srcPort, ipID)

	if performanceEnabled.Load() {
		recordTiming("PacketPrep", time.Since(timingStart))
	}

	return packet, nil
}

func packetSender(ctx context.Context, xsk *xdp.Socket, packetQueue <-chan PacketInfo, wg *sync.WaitGroup, config *Config) {
	defer wg.Done()
	appLogger.Info("Packet sender started.")

	pollTimeout := config.PollTimeoutMs
	ringCapacity := xsk.NumFreeTxSlots()
	if ringCapacity <= 0 {
		ringCapacity = 2048
	}
	batchController := newTxBatchController(config, ringCapacity)
	publishTxBatchController(batchController)
	defer publishTxBatchMetrics(batchController)
	retryLens := make([]uint64, 0, batchController.max)

	for {
		select {
		case <-ctx.Done():
			appLogger.Info("Packet sender received stop signal. Finalizing...")
			finalizeTransmission(xsk, config)
			appLogger.Success("Packet sender finished.")
			return
		default:
		}

		// Smart batching: determine batch size based on waiting packets and free slots.
		packetsInQueue := len(packetQueue)
		if packetsInQueue == 0 {
			if xsk.NumTransmitted() > 0 {
				_, _, pollErr := xsk.Poll(pollTimeout)
				atomic.AddUint64(&senderPolls, 1)
				if pollErr != nil && pollErr != unix.ETIMEDOUT && pollErr != unix.EINTR && pollErr != unix.EAGAIN {
					atomic.AddUint64(&senderPollErrors, 1)
					appLogger.Warn("Sender idle Poll error: %v", pollErr)
				}
				numCompleted := xsk.NumCompleted()
				if numCompleted > 0 {
					xsk.Complete(numCompleted)
					atomic.AddUint64(&senderCompletions, uint64(numCompleted))
				}
			} else {
				time.Sleep(50 * time.Microsecond)
			}
			continue
		}
		packetsInQueue = batchController.Coalesce(packetQueue, packetsInQueue, ctx)

		_, _, pollErr := xsk.Poll(0)
		atomic.AddUint64(&senderPolls, 1)
		if pollErr != nil && pollErr != unix.ETIMEDOUT && pollErr != unix.EINTR && pollErr != unix.EAGAIN {
			atomic.AddUint64(&senderPollErrors, 1)
			appLogger.Warn("Sender Poll error: %v", pollErr)
		} else {
			numCompleted := xsk.NumCompleted()
			if numCompleted > 0 {
				xsk.Complete(numCompleted)
				atomic.AddUint64(&senderCompletions, uint64(numCompleted))
			}
		}

		freeSlots := xsk.NumFreeTxSlots()
		if freeSlots == 0 {
			pollStart := time.Now()
			_, _, pollErr = xsk.Poll(pollTimeout)
			recordTiming("Sender_PollWait", time.Since(pollStart))
			atomic.AddUint64(&senderPolls, 1)

			if pollErr != nil && pollErr != unix.ETIMEDOUT && pollErr != unix.EINTR {
				atomic.AddUint64(&senderPollErrors, 1)
				appLogger.Warn("Sender Poll(timeout) error: %v", pollErr)
			}
			numCompleted := xsk.NumCompleted()
			if numCompleted > 0 {
				xsk.Complete(numCompleted)
				atomic.AddUint64(&senderCompletions, uint64(numCompleted))
			}
			freeSlots = xsk.NumFreeTxSlots()
			if freeSlots == 0 {
				atomic.AddUint64(&senderDescriptorStarves, 1)
				batchController.RecordStarve(len(packetQueue), cap(packetQueue))
				runtime.Gosched()
				continue
			}
		}

		// Request a number of descriptors matching the smaller of available packets or free slots.
		descsToRequest := batchController.DesiredBatch(packetsInQueue, freeSlots)
		if descsToRequest == 0 {
			runtime.Gosched()
			continue
		}

		getDescsStart := time.Now()
		descs := xsk.GetDescs(descsToRequest, false)
		recordTiming("Sender_GetDescs", time.Since(getDescsStart))

		if len(descs) == 0 {
			batchController.Observe(descsToRequest, 0, 0, freeSlots, len(packetQueue), cap(packetQueue))
			runtime.Gosched()
			continue
		}
		if cap(retryLens) < len(descs) {
			retryLens = make([]uint64, len(descs))
		}
		retryLens = retryLens[:len(descs)]
		for i := range retryLens {
			retryLens[i] = 0
		}

		descsFilled := 0

		fillLoopStart := time.Now()
	fillLoop:
		for i := 0; i < len(descs); i++ {
			select {
			case pktInfo, ok := <-packetQueue:
				if !ok {
					appLogger.Warn("Packet queue closed. Sender stopping fill loop.")
					break fillLoop
				}
				if len(pktInfo.PacketBytes) == 0 {
					appLogger.Warn("Empty packet bytes for domain %s", pktInfo.Domain)
					if pktInfo.ReusablePacket {
						releasePacketByteBuffer(pktInfo.PacketBytes)
					}
					continue
				}

				frame := xsk.GetFrame(descs[descsFilled])
				if len(frame) < len(pktInfo.PacketBytes) {
					appLogger.Error("Frame size (%d) too small for packet (%d bytes) for domain %s. Skipping.", len(frame), len(pktInfo.PacketBytes), pktInfo.Domain)
					if pktInfo.ReusablePacket {
						releasePacketByteBuffer(pktInfo.PacketBytes)
					}
					continue
				}

				frameLen := copy(frame, pktInfo.PacketBytes)
				if pktInfo.ReusablePacket {
					releasePacketByteBuffer(pktInfo.PacketBytes)
				}
				descs[descsFilled].Len = uint32(frameLen)
				if pktInfo.Attempt > 1 {
					retryLens[descsFilled] = uint64(frameLen)
				}

				descsFilled++

			default:
				break fillLoop
			}
		}
		recordTiming("Sender_FillLoop", time.Since(fillLoopStart))

		if descsFilled > 0 {
			transmitStart := time.Now()
			numSubmitted := xsk.Transmit(descs[:descsFilled])
			recordTiming("Sender_Transmit", time.Since(transmitStart))
			atomic.AddUint64(&senderSubmittedPackets, uint64(numSubmitted))
			var submittedBytes uint64
			var submittedRetryBytes uint64
			for i := 0; i < numSubmitted; i++ {
				submittedBytes += uint64(descs[i].Len)
				submittedRetryBytes += retryLens[i]
			}
			atomic.AddUint64(&senderSubmittedBytes, submittedBytes)
			atomic.AddUint64(&senderRetrySubmittedBytes, submittedRetryBytes)
			atomic.AddUint64(&senderInitialSubmittedBytes, submittedBytes-submittedRetryBytes)

			if numSubmitted < descsFilled {
				atomic.AddUint64(&senderPartialSubmissions, 1)
				appLogger.Warn("Sender failed to submit %d packets (%d/%d). Manager will retry.", descsFilled-numSubmitted, numSubmitted, descsFilled)
			}
			batchController.Observe(descsToRequest, descsFilled, numSubmitted, freeSlots, len(packetQueue), cap(packetQueue))

		} else {
			batchController.Observe(descsToRequest, 0, 0, freeSlots, len(packetQueue), cap(packetQueue))
			runtime.Gosched()
		}

		select {
		case <-ctx.Done():
			break
		default:

		}

	}

}

func finalizeTransmission(xsk *xdp.Socket, config *Config) {
	if config.Verbose {
		appLogger.Info("Starting transmission finalization...")
	}
	startTime := time.Now()
	timeout := 1000 * time.Millisecond

	for time.Since(startTime) < timeout {
		numTransmitting := xsk.NumTransmitted()
		if numTransmitting == 0 {
			if config.Verbose {
				appLogger.Info("Finalization: No packets transmitting after %.2fs.", time.Since(startTime).Seconds())
			}
			break
		}

		_, _, pollErr := xsk.Poll(20)
		if pollErr != nil && pollErr != unix.ETIMEDOUT && pollErr != unix.EINTR {
			appLogger.Warn("Final poll error: %v", pollErr)
		}

		completed := xsk.NumCompleted()
		if completed > 0 {
			xsk.Complete(completed)
			atomic.AddUint64(&senderCompletions, uint64(completed))
			if config.Verbose {
				appLogger.Info("Finalization: Completed %d packets", completed)
			}

		} else if pollErr == unix.ETIMEDOUT || pollErr == unix.EINTR || pollErr == nil {
			runtime.Gosched()
		} else {
			break
		}
	}

	finalNumTransmitting := xsk.NumTransmitted()
	if finalNumTransmitting > 0 {
		appLogger.Warn("Finalization finished, but %d packets still marked as transmitting.", finalNumTransmitting)
	} else if config.Verbose {
		appLogger.Success("Finalization complete.")
	}
}

func statsCollector(updateChan <-chan StatsUpdateData, stopStats <-chan struct{}, programDone chan<- struct{}, config *Config, progressDisplay *ProgressDisplay) {
	if !config.Quiet {
		appLogger.Info("Statistics collector started.")
	}

	var lastUpdate StatsUpdateData
	statsInterval, _ := time.ParseDuration(config.StatsInterval)
	if statsInterval <= 0 {
		statsInterval = 2 * time.Second
	}
	ticker := time.NewTicker(statsInterval)
	defer ticker.Stop()
	running := true

	if progressDisplay != nil && !config.Quiet {
		progressDisplay.Start()
	}

	for running {
		select {
		case updateData, ok := <-updateChan:
			if !ok {
				running = false
				break
			}
			lastUpdate = updateData

		case <-ticker.C:
			if lastUpdate.TotalDomains > 0 && progressDisplay != nil && !config.Quiet {
				progressDisplay.Update(lastUpdate)
			}

		case <-stopStats:
			running = false
			break
		}
	}

	if progressDisplay != nil {
		progressDisplay.Stop()
	}

	if !config.Quiet {
		fmt.Println()
		appLogger.Info("Statistics collector shutting down.")

		if lastUpdate.TotalDomains > 0 {
			prog := float64(lastUpdate.RespondedDomains+lastUpdate.FailedDomains) / float64(lastUpdate.TotalDomains) * 100
			statsLine := fmt.Sprintf("Final Stats: D:%d | Rsp:%d | Fail:%d | Pend:%d | Rx:%d | RawTX:%d | RawRate:%d pps | RawAvg:%.1f pps | Time:%.1fs | Prog:%.1f%%",
				lastUpdate.TotalDomains, lastUpdate.RespondedDomains, lastUpdate.FailedDomains, lastUpdate.RetryingDomains,
				lastUpdate.ReceivedPackets, lastUpdate.PacketsSentRaw, lastUpdate.PacketsPerSecRaw,
				lastUpdate.AvgPacketsPerSecRaw, lastUpdate.Duration, prog)
			appLogger.Info("%s", statsLine)
		}
	}
	programDone <- struct{}{}
}

func calculateAndSendStats(xsk *xdp.Socket, startTime time.Time, lastRawStats xdp.Stats, lastStatsTime time.Time, smoothedPPS float64, totalDomainsInFile int, domainsCurrentlyManaged int, packetQueueSize int, packetQueueCapacity int, statsUpdateChan chan<- StatsUpdateData) (xdp.Stats, time.Time, float64) {
	now := time.Now()
	duration := now.Sub(startTime).Seconds()
	currentReceived := atomic.LoadUint64(&receivedPackets)
	curProcessed := atomic.LoadUint64(&totalDomainsProcessed)
	curResponded := atomic.LoadUint64(&respondedDomainsCount)
	curRawStats, _ := xsk.Stats()
	txFrameBytes := atomic.LoadUint64(&senderSubmittedBytes)
	rxFrameBytes := atomic.LoadUint64(&rxFrameBytesReceived)

	intervalPacketsRaw := curRawStats.Completed - lastRawStats.Completed

	intervalSeconds := now.Sub(lastStatsTime).Seconds()
	intervalRateRaw := uint64(0)
	if intervalSeconds > 0 {
		intervalRateRaw = uint64(float64(intervalPacketsRaw) / intervalSeconds)
	}
	avgRateRaw := 0.0
	if duration > 0 {
		avgRateRaw = float64(curRawStats.Completed) / duration
	}
	usefulAnswersPerSecond := 0.0
	if duration > 0 {
		usefulAnswersPerSecond = float64(currentReceived) / duration
	}
	dropMutex.RLock()
	bpfDrops := bpfDropCount
	userDrops := userspaceDropCount
	dropMutex.RUnlock()

	const smoothingFactor = 0.1 // Adjust for more or less smoothing
	newSmoothedPPS := (float64(intervalRateRaw) * smoothingFactor) + (smoothedPPS * (1 - smoothingFactor))

	finalRespondedApprox := int(curResponded)
	finalFailedApprox := int(curProcessed) - finalRespondedApprox
	if finalFailedApprox < 0 {
		finalFailedApprox = 0
	}

	updateData := StatsUpdateData{
		TotalDomains:             totalDomainsInFile,
		RespondedDomains:         finalRespondedApprox,
		RetryingDomains:          domainsCurrentlyManaged,
		FailedDomains:            finalFailedApprox,
		InFlightDomains:          domainsCurrentlyManaged,
		PacketQueueSize:          packetQueueSize,
		PacketQueueCapacity:      packetQueueCapacity,
		ReceivedPackets:          currentReceived,
		PacketsSentRaw:           curRawStats.Completed,
		PacketsPerSecRaw:         intervalRateRaw,
		AvgPacketsPerSecRaw:      avgRateRaw,
		SmoothedPacketsPerSecRaw: newSmoothedPPS,
		TxMegabytesPerSecond:     megabytesPerSecond(txFrameBytes, duration),
		RxMegabytesPerSecond:     megabytesPerSecond(rxFrameBytes, duration),
		TotalMegabytesPerSecond:  megabytesPerSecond(txFrameBytes+rxFrameBytes, duration),
		UsefulAnswersPerSecond:   usefulAnswersPerSecond,
		BPFDrops:                 bpfDrops,
		UserSpaceDrops:           userDrops,
		Duration:                 duration,
	}

	select {
	case statsUpdateChan <- updateData:
	default:
	}

	return curRawStats, now, newSmoothedPPS
}

type PrettyDnsFlags struct {
	Authoritative      bool `json:"Authoritative"`
	Truncated          bool `json:"Truncated"`
	RecursionDesired   bool `json:"RecursionDesired"`
	RecursionAvailable bool `json:"RecursionAvailable"`
	AuthenticatedData  bool `json:"AuthenticatedData"`
	CheckingDisabled   bool `json:"CheckingDisabled"`
}

type PrettyDnsQuestion struct {
	Name  string `json:"Name"`
	Type  string `json:"Type"`
	Class string `json:"Class"`
}

type PrettyDnsAnswer struct {
	Name  string `json:"Name"`
	Type  string `json:"Type"`
	Class string `json:"Class"`
	TTL   uint32 `json:"TTL"`
	Data  string `json:"Data"`
}

type PrettyDnsMsg struct {
	TransactionID uint16              `json:"TransactionID"`
	MessageType   string              `json:"MessageType"`
	Opcode        string              `json:"Opcode"`
	ResponseCode  string              `json:"ResponseCode"`
	Flags         PrettyDnsFlags      `json:"Flags"`
	Question      []PrettyDnsQuestion `json:"Question"`
	Answers       []PrettyDnsAnswer   `json:"Answers"`
	Authority     []PrettyDnsAnswer   `json:"Authority"`
	Additional    []PrettyDnsAnswer   `json:"Additional"`
}

func prettifyDnsMsg(msg *dns.Msg) *PrettyDnsMsg {
	if msg == nil {
		return nil
	}

	pretty := &PrettyDnsMsg{
		TransactionID: msg.Id,
		MessageType:   "Query",
		Opcode:        dns.OpcodeToString[msg.Opcode],
		ResponseCode:  dns.RcodeToString[msg.Rcode],
		Flags: PrettyDnsFlags{
			Authoritative:      msg.Authoritative,
			Truncated:          msg.Truncated,
			RecursionDesired:   msg.RecursionDesired,
			RecursionAvailable: msg.RecursionAvailable,
			AuthenticatedData:  msg.AuthenticatedData,
			CheckingDisabled:   msg.CheckingDisabled,
		},
		Question:   make([]PrettyDnsQuestion, len(msg.Question)),
		Answers:    make([]PrettyDnsAnswer, 0, len(msg.Answer)),
		Authority:  make([]PrettyDnsAnswer, 0, len(msg.Ns)),
		Additional: make([]PrettyDnsAnswer, 0, len(msg.Extra)),
	}

	if msg.Response {
		pretty.MessageType = "Response"
	}

	for i, q := range msg.Question {
		pretty.Question[i] = PrettyDnsQuestion{
			Name:  q.Name,
			Type:  dns.TypeToString[q.Qtype],
			Class: dns.ClassToString[q.Qclass],
		}
	}

	mapRR := func(rr dns.RR) PrettyDnsAnswer {
		hdr := rr.Header()
		var data string

		switch v := rr.(type) {
		case *dns.A:
			data = v.A.String()
		case *dns.AAAA:
			data = v.AAAA.String()
		case *dns.CNAME:
			data = v.Target
		case *dns.MX:
			data = fmt.Sprintf("%d %s", v.Preference, v.Mx)
		case *dns.NS:
			data = v.Ns
		case *dns.PTR:
			data = v.Ptr
		case *dns.SOA:
			data = fmt.Sprintf("%s %s %d %d %d %d %d", v.Ns, v.Mbox, v.Serial, v.Refresh, v.Retry, v.Expire, v.Minttl)
		case *dns.SRV:
			data = fmt.Sprintf("%d %d %d %s", v.Priority, v.Weight, v.Port, v.Target)
		case *dns.TXT:
			data = fmt.Sprintf(`"%s"`, strings.Join(v.Txt, `" "`))
		case *dns.OPT:
			return PrettyDnsAnswer{Name: ".", Type: "OPT"}
		default:
			fullString := rr.String()
			headerString := hdr.String()
			if len(fullString) > len(headerString) && strings.HasPrefix(fullString, headerString) {
				data = strings.TrimSpace(fullString[len(headerString):])
			} else {
				data = fullString
			}
		}

		return PrettyDnsAnswer{
			Name:  hdr.Name,
			Type:  dns.TypeToString[hdr.Rrtype],
			Class: dns.ClassToString[hdr.Class],
			TTL:   hdr.Ttl,
			Data:  data,
		}
	}

	for _, rr := range msg.Answer {
		pretty.Answers = append(pretty.Answers, mapRR(rr))
	}
	for _, rr := range msg.Ns {
		pretty.Authority = append(pretty.Authority, mapRR(rr))
	}
	for _, rr := range msg.Extra {
		if _, ok := rr.(*dns.OPT); !ok {
			pretty.Additional = append(pretty.Additional, mapRR(rr))
		}
	}

	filteredAnswers := make([]PrettyDnsAnswer, 0, len(pretty.Answers))
	for _, ans := range pretty.Answers {
		if ans.Name != "" || ans.Type != "" || ans.Class != "" || ans.Data != "" {
			filteredAnswers = append(filteredAnswers, ans)
		}
	}
	pretty.Answers = filteredAnswers

	filteredAuthority := make([]PrettyDnsAnswer, 0, len(pretty.Authority))
	for _, auth := range pretty.Authority {
		if auth.Name != "" || auth.Type != "" || auth.Class != "" || auth.Data != "" {
			filteredAuthority = append(filteredAuthority, auth)
		}
	}
	pretty.Authority = filteredAuthority
	return pretty
}

func feedDomainsToQueue(domainsToFeed []string, packetQueue chan<- PacketInfo, domainStates *haxmap.Map[string, *DomainStatus], processedHistory *haxmap.Map[string, struct{}], retryQueue *retryScheduler, packetTemplate []byte, config *Config, rng *rand.Rand, resolverTracker *resolverTracker, errorGrouper *ErrorGrouper) int {
	if config.Verbose {
		appLogger.Debug("Feeding batch of %d domains...", len(domainsToFeed))
	}
	addedAndQueued := 0

	for _, fqdn := range domainsToFeed {
		// Full deduplication against all domains ever queued using the new history map.
		if _, loaded := processedHistory.GetOrSet(fqdn, struct{}{}); loaded {
			continue // Domain already seen, skip.
		}

		// If we are here, it's a new, unique domain.
		atomic.AddUint64(&totalUniqueDomains, 1)

		now := time.Now()
		choice, ok := resolverTracker.Select(rng, -1, false, now)
		if !ok {
			err := fmt.Errorf("no nameservers configured")
			errorGrouper.RecordError(err, fqdn)
			if config.Verbose {
				appLogger.Error("Error preparing packet for %s: No nameservers configured. Skipping this domain.", fqdn)
			}
			atomic.AddUint64(&totalDomainsProcessed, 1)
			domainStates.Del(fqdn) // Clean up state for skipped domain
			continue
		}

		packetBytes, err := prepareSinglePacket(packetTemplate, fqdn, choice.IP, rng)
		if err != nil {
			errorGrouper.RecordError(err, fqdn)
			if config.Verbose {
				appLogger.Error("Error preparing initial packet for %s via %s: %v. Skipping this domain.", fqdn, choice.Address, err)
			}
			atomic.AddUint64(&totalDomainsProcessed, 1)
			domainStates.Del(fqdn) // Clean up state for skipped domain
			continue
		}

		// Set initial state for in-flight tracking.
		sentAt := time.Now()
		domainStates.Set(fqdn, &DomainStatus{
			AttemptsMade:          1,
			Responded:             false,
			LastAttempt:           sentAt,
			LastResolverIndex:     choice.Index,
			PreviousResolverIndex: -1,
		})
		resolverTracker.RecordSent(choice.Index)

		pktInfo := PacketInfo{Domain: fqdn, PacketBytes: packetBytes, Attempt: 1, ResolverIndex: choice.Index}
		addedAndQueued++
		if performanceEnabled.Load() {
			queueStart := time.Now()
			packetQueue <- pktInfo
			recordTiming("Manager_PacketQueueSend", time.Since(queueStart))
		} else {
			packetQueue <- pktInfo
		}
		atomic.AddUint64(&initialPacketsQueued, 1)
		observePacketQueueLen(len(packetQueue))
		retryQueue.Schedule(fqdn, 1, sentAt.Add(resolverTracker.RetryTimeout(choice.Index, config.RetryTimeout)), sentAt, choice.Index)
	}
	if config.Verbose {
		appLogger.Debug("Fed batch complete. Added/Queued %d domains.", addedAndQueued)
	}
	return addedAndQueued
}

func runAsyncResultWriter(config *Config) (chan<- []byte, func() (int64, int64, int64)) {
	if config.OutputFile == "" {
		// Return a dummy channel and a no-op closer if no output file is specified.
		dummyChan := make(chan []byte)
		go func() {
			for range dummyChan {
			}
		}()
		return dummyChan, func() (int64, int64, int64) {
			close(dummyChan)
			return 0, 0, 0
		}
	}

	payloadChan := make(chan []byte, 16384)
	var wgParser sync.WaitGroup
	var wgWriter sync.WaitGroup
	numWorkers := runtime.NumCPU()
	if numWorkers < 1 {
		numWorkers = 1
	}

	var savedCount, skippedCount, errorCount atomic.Int64
	skipCodes := make(map[int]struct{}, len(config.CodesToSkip))
	for _, code := range config.CodesToSkip {
		skipCodes[code] = struct{}{}
	}

	if config.OutputMode == "names" {
		lineChan := make(chan string, 16384)
		wgParser.Add(numWorkers)
		for i := 0; i < numWorkers; i++ {
			go func() {
				defer wgParser.Done()
				for payload := range payloadChan {
					if len(payload) < 4 {
						errorCount.Add(1)
						continue
					}
					if _, skip := skipCodes[int(payload[3]&0x0f)]; skip {
						skippedCount.Add(1)
						continue
					}
					fqdn, ok := getFqdnFromDnsQuery(payload)
					if !ok {
						errorCount.Add(1)
						continue
					}
					lineChan <- fqdn
					savedCount.Add(1)
				}
			}()
		}

		wgWriter.Add(1)
		go func() {
			defer wgWriter.Done()
			appLogger.Info("Async names result writer started. Saving to %s...", config.OutputFile)
			file, err := os.Create(config.OutputFile)
			if err != nil {
				appLogger.Fatal("Error creating output file '%s': %v. Writer will not run.", config.OutputFile, err)
				return
			}
			defer file.Close()

			writer := bufio.NewWriterSize(file, 65536)
			defer writer.Flush()

			for line := range lineChan {
				_, _ = writer.WriteString(line)
				_, _ = writer.WriteString("\n")
			}
			appLogger.Success("Async names result writer finished writing to file.")
		}()

		closeFn := func() (int64, int64, int64) {
			close(payloadChan)
			wgParser.Wait()
			close(lineChan)
			wgWriter.Wait()
			appLogger.Info("Async result writer has shut down.")
			return savedCount.Load(), skippedCount.Load(), errorCount.Load()
		}

		return payloadChan, closeFn
	}

	jsonChan := make(chan []byte, 16384)
	wgParser.Add(numWorkers)
	for i := 0; i < numWorkers; i++ {
		go func() {
			defer wgParser.Done()
			for payload := range payloadChan {
				msg := new(dns.Msg)
				if err := msg.Unpack(payload); err != nil {
					errorCount.Add(1)
					continue
				}

				if _, skip := skipCodes[msg.Rcode]; skip {
					skippedCount.Add(1)
					continue
				}
				prettyMsg := prettifyDnsMsg(msg)
				jsonData, err := json.Marshal(prettyMsg)
				if err != nil {
					errorCount.Add(1)
					continue
				}
				jsonChan <- jsonData
				savedCount.Add(1)
			}
		}()
	}

	wgWriter.Add(1)
	go func() {
		defer wgWriter.Done()
		appLogger.Info("Async JSON result writer started. Saving to %s...", config.OutputFile)
		file, err := os.Create(config.OutputFile)
		if err != nil {
			appLogger.Fatal("Error creating output file '%s': %v. Writer will not run.", config.OutputFile, err)
			return
		}
		defer file.Close()

		writer := bufio.NewWriterSize(file, 65536)
		defer writer.Flush()

		for jsonData := range jsonChan {
			_, _ = writer.Write(jsonData)
			_, _ = writer.WriteString("\n")
		}
		appLogger.Success("Async JSON result writer finished writing to file.")
	}()

	closeFn := func() (int64, int64, int64) {
		close(payloadChan)
		wgParser.Wait()
		close(jsonChan)
		wgWriter.Wait()
		appLogger.Info("Async result writer has shut down.")
		return savedCount.Load(), skippedCount.Load(), errorCount.Load()
	}

	return payloadChan, closeFn
}

func transmitPackets(xsk *xdp.Socket, source domainSource, config *Config, shutdownChan <-chan struct{}, totalDomainsInFile int, errorGrouper *ErrorGrouper) error {

	processedHistory := haxmap.New[string, struct{}]()
	domainStates := haxmap.New[string, *DomainStatus]()
	retryQueue := newRetryScheduler(boundedFeedBatchSize(config.MaxBatchSize))
	var failedDomainsList []string

	atomic.StoreUint64(&totalDomainsProcessed, 0)
	atomic.StoreUint64(&totalUniqueDomains, 0)
	atomic.StoreUint64(&respondedDomainsCount, 0)
	atomic.StoreUint64(&domainsRequiringRetries, 0)
	atomic.StoreUint64(&totalRetryAttempts, 0)
	atomic.StoreUint64(&firstAttemptSuccesses, 0)
	atomic.StoreUint64(&dnsPayloadBytesReceived, 0)
	atomic.StoreUint64(&rxFrameBytesReceived, 0)
	atomic.StoreUint64(&usefulRxFrameBytes, 0)
	atomic.StoreUint64(&ringbufRecordsRead, 0)
	atomic.StoreUint64(&ringbufBytesRead, 0)
	atomic.StoreUint64(&ringbufMalformedRecords, 0)
	atomic.StoreUint64(&ringbufNameParseFailures, 0)
	atomic.StoreUint64(&cacheWrites, 0)
	atomic.StoreUint64(&initialPacketsQueued, 0)
	atomic.StoreUint64(&retryPacketsQueued, 0)
	atomic.StoreUint64(&packetPreparationErrors, 0)
	atomic.StoreUint64(&senderPolls, 0)
	atomic.StoreUint64(&senderPollErrors, 0)
	atomic.StoreUint64(&senderCompletions, 0)
	atomic.StoreUint64(&senderDescriptorStarves, 0)
	atomic.StoreUint64(&senderSubmittedPackets, 0)
	atomic.StoreUint64(&senderSubmittedBytes, 0)
	atomic.StoreUint64(&senderInitialSubmittedBytes, 0)
	atomic.StoreUint64(&senderRetrySubmittedBytes, 0)
	atomic.StoreUint64(&senderPartialSubmissions, 0)
	atomic.StoreUint64(&senderBatchSamples, 0)
	atomic.StoreUint64(&senderBatchRequestedPackets, 0)
	atomic.StoreUint64(&senderBatchActualPackets, 0)
	atomic.StoreUint64(&senderBatchSubmittedPackets, 0)
	atomic.StoreUint64(&senderBatchMaxActual, 0)
	atomic.StoreUint64(&senderBatchTarget, 0)
	atomic.StoreUint64(&senderBatchStart, 0)
	atomic.StoreUint64(&senderBatchMin, 0)
	atomic.StoreUint64(&senderBatchMax, 0)
	atomic.StoreUint64(&senderBatchRingCapacity, 0)
	atomic.StoreUint64(&senderBatchEnabled, 0)
	atomic.StoreUint64(&senderFreeTxSlotsLast, 0)
	atomic.StoreUint64(&senderRingPressureEWMABits, 0)
	atomic.StoreUint64(&senderBatchIncreases, 0)
	atomic.StoreUint64(&senderBatchDecreases, 0)
	atomic.StoreUint64(&senderBatchHolds, 0)
	atomic.StoreUint64(&senderCoalesceWaits, 0)
	atomic.StoreUint64(&senderCoalesceHits, 0)
	atomic.StoreUint64(&senderCoalesceTimeouts, 0)
	atomic.StoreUint64(&senderCoalesceNanoseconds, 0)
	atomic.StoreUint64(&senderCoalesceDurationNanos, 0)
	atomic.StoreUint64(&senderCoalesceMin, 0)
	atomic.StoreUint64(&responseNotificationsQueued, 0)
	atomic.StoreUint64(&responseNotificationsDropped, 0)
	atomic.StoreUint64(&responseNotificationsProcessed, 0)
	atomic.StoreUint64(&retryDeadlinesScheduled, 0)
	atomic.StoreUint64(&retryDeadlinesPopped, 0)
	atomic.StoreUint64(&retryDeadlinesStale, 0)
	atomic.StoreUint64(&retryDeadlineCacheHits, 0)
	atomic.StoreUint64(&retryDeadlinesDeferred, 0)
	senderBatchLastReason.Store("")
	for i := range txBatchHistogram {
		atomic.StoreUint64(&txBatchHistogram[i], 0)
	}
	packetQueueHighWater.Store(0)

	// --- Channel for streaming domains from file ---
	processedDomainsChan := make(chan string, boundedPacketQueueCapacity(config.MaxBatchSize))

	// --- Start file streaming goroutine ---
	go func() {
		// Delay domain streaming slightly to allow progress display to initialize
		time.Sleep(100 * time.Millisecond)
		source.stream(processedDomainsChan)
	}()

	initialQueueCapacity := boundedPacketQueueCapacity(config.MaxBatchSize)
	packetQueue := make(chan PacketInfo, initialQueueCapacity)
	responseChan := make(chan ResponseEvent, boundedResponseQueueCapacity(config.MaxBatchSize))
	trafficController := newAdaptiveTrafficController(config)
	defer trafficController.Close()
	setResponseSink(responseChan)
	defer clearResponseSink()
	if !config.Quiet {
		appLogger.Info("Packet queue capacity: %d", initialQueueCapacity)
		appLogger.Info("Initial in-flight limit: %d (adaptive=%t, min=%d, max=%d)",
			trafficController.CurrentInFlight(),
			config.AdaptiveTraffic,
			trafficController.min,
			trafficController.max)
	}

	stopStats := make(chan struct{})
	programDone := make(chan struct{})
	var senderWg sync.WaitGroup
	statsUpdateChan := make(chan StatsUpdateData, 20)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Create progress display
	var progressDisplay *ProgressDisplay
	progressMode := effectiveProgressMode(config)
	if progressMode != "none" {
		progressDisplay = NewProgressDisplay(int64(totalDomainsInFile), progressMode)
	}

	// Start bottleneck reporter if in verbose mode
	var reporterWg sync.WaitGroup
	if config.Verbose {
		reporterWg.Add(1)
		go func() {
			defer reporterWg.Done()
			bottleneckReporter(ctx, config)
		}()
	}

	go statsCollector(statsUpdateChan, stopStats, programDone, config, progressDisplay)
	senderWg.Add(1)

	go packetSender(ctx, xsk, packetQueue, &senderWg, config)

	// Start the async result writer
	writeChan, closeWriter := runAsyncResultWriter(config)

	rng := rand.New(rand.NewSource(uint64(time.Now().UnixNano())))
	resolverTracker := newResolverTracker(config)
	link, err := netlink.LinkByName(config.NIC)
	if err != nil {
		appLogger.Fatal("Failed to get link by name: %v", err)
	}
	srcMAC, dstMAC, err := ResolveMACAddresses(config, link)
	if err != nil {
		appLogger.Fatal("Failed to resolve MAC addresses: %v", err)
	}
	srcIP := net.ParseIP(config.SrcIP)
	if srcIP == nil {
		appLogger.Fatal("Failed to parse source IP: %v", err)
	}

	packetTemplate, err := createPacketTemplate(srcIP, srcMAC, dstMAC, config)
	if err != nil {
		appLogger.Fatal("Failed to create packet template: %v", err)
	}

	startTime := time.Now()

	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	var lastRawStats xdp.Stats
	var lastStatsTime = startTime
	var smoothedPPS float64
	domainsCurrentlyManaged := 0
	noProgressTicks := 0
	const noProgressTimeoutTicks = 200 // 10 seconds at a 50ms tick rate

loop:
	for {
		select {
		case <-shutdownChan:
			appLogger.Warn("Shutdown signal received by manager. Stopping loop.")
			break loop
		case <-ticker.C:
			prevPending := domainsCurrentlyManaged
			pendingCount := checkAndRetryDomains(ctx, domainStates, retryQueue, responseChan, packetQueue, packetTemplate, config, rng, resolverTracker, trafficController.RetryQueueLimit(), &failedDomainsList, writeChan, false)
			domainsCurrentlyManaged = pendingCount
			inputBacklog := 0
			if processedDomainsChan != nil {
				inputBacklog = len(processedDomainsChan)
			}
			trafficController.Observe(time.Now(), domainsCurrentlyManaged, inputBacklog, len(packetQueue), cap(packetQueue))

			// Feed new domains from the async processor
			feedCapacity := trafficController.FeedCapacity(domainsCurrentlyManaged)
			if feedCapacity > 0 && processedDomainsChan != nil {
				feedBatchSize := boundedFeedBatchSize(config.MaxBatchSize)
				if feedBatchSize > feedCapacity {
					feedBatchSize = feedCapacity
				}
				domainsToFeed := make([]string, 0, feedBatchSize)
			batchFillLoop:
				for i := 0; i < feedBatchSize; i++ {
					select {
					case fqdn, ok := <-processedDomainsChan:
						if !ok {
							processedDomainsChan = nil // sentinel for closed channel
							appLogger.Info("Domain streaming finished.")
							break batchFillLoop
						}
						// Normalize domain on the fly
						processedDomain := strings.TrimSpace(fqdn)
						if processedDomain != "" {
							if !strings.HasSuffix(processedDomain, ".") {
								processedDomain += "."
							}
							domainsToFeed = append(domainsToFeed, processedDomain)
						}
					default:
						// Channel is empty for now, stop trying to fill the batch
						break batchFillLoop
					}
				}
				if len(domainsToFeed) > 0 {
					feedStart := time.Now()
					added := feedDomainsToQueue(domainsToFeed, packetQueue, domainStates, processedHistory, retryQueue, packetTemplate, config, rng, resolverTracker, errorGrouper)
					domainsCurrentlyManaged += added
					recordTiming("Manager_FeedQueue", time.Since(feedStart))
				}
			}

			statsStart := time.Now()
			lastRawStats, lastStatsTime, smoothedPPS = calculateAndSendStats(xsk, startTime, lastRawStats, lastStatsTime, smoothedPPS, totalDomainsInFile, domainsCurrentlyManaged, len(packetQueue), cap(packetQueue), statsUpdateChan)
			recordTiming("Manager_CalculateStats", time.Since(statsStart))

			// Stalemate and exit condition logic
			if processedDomainsChan == nil {
				if domainsCurrentlyManaged == 0 {
					appLogger.Success("\nAll domains processed and queue/retries are clear.")
					break loop
				}

				// Check for stalemate
				if domainsCurrentlyManaged > 0 && domainsCurrentlyManaged == prevPending {
					noProgressTicks++
				} else {
					noProgressTicks = 0 // Progress was made, reset counter
				}

				if noProgressTicks > noProgressTimeoutTicks {
					appLogger.Warn("\nStalemate detected. Forcing exit with %d pending domains.", domainsCurrentlyManaged)
					domainStates.ForEach(func(fqdn string, status *DomainStatus) bool {
						failedDomainsList = append(failedDomainsList, fqdn)
						return true
					})
					break loop
				}
			}
		}
	}

	appLogger.Info("Manager loop finished. Draining final responses...")
	checkAndRetryDomains(ctx, domainStates, retryQueue, responseChan, packetQueue, packetTemplate, config, rng, resolverTracker, trafficController.RetryQueueLimit(), &failedDomainsList, writeChan, true)

	appLogger.Info("Stopping packet sender via context cancellation...")
	cancel()
	senderWg.Wait()
	appLogger.Success("Packet sender stopped.")
	if config.Verbose {
		reporterWg.Wait()
		appLogger.Info("Bottleneck reporter stopped.")
	}

	appLogger.Info("Closing packet queue...")
	close(packetQueue)

	appLogger.Info("Stopping statistics collector...")
	close(stopStats)
	<-programDone
	appLogger.Success("Statistics collector stopped.")

	appLogger.Info("Closing result writer and waiting for completion...")
	savedCount, skippedCount, errorCount := closeWriter()
	finalSentXDP, _ := xsk.Stats()
	finalFailed := len(failedDomainsList)

	if config.Verbose {
		printPerformanceReport(config)
	}

	report := buildRuntimeMetricsReport(config, startTime, totalDomainsInFile, savedCount, skippedCount, errorCount, finalFailed, finalSentXDP, trafficController, resolverTracker)
	if config.MetricsFile != "" {
		if err := writeRuntimeMetricsFile(config.MetricsFile, report); err != nil {
			appLogger.Warn("Failed to write metrics file: %v", err)
		} else {
			appLogger.Info("Metrics written to %s", config.MetricsFile)
		}
	}

	renderRunSummary(config, report, failedDomainsList)

	return nil
}

func countLines(filename string) (int, error) {
	file, err := os.Open(filename)
	if err != nil {
		return 0, fmt.Errorf("error opening file '%s' for counting: %w", filename, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	// Increase buffer size for scanner to handle long lines efficiently.
	const maxCapacity = 1024 * 1024
	buf := make([]byte, maxCapacity)
	scanner.Buffer(buf, maxCapacity)

	count := 0
	for scanner.Scan() {
		// We only care about non-empty lines, to match the streaming logic.
		if len(bytes.TrimSpace(scanner.Bytes())) > 0 {
			count++
		}
	}

	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("error scanning file '%s': %w", filename, err)
	}

	return count, nil
}

func printSimpleUsage(w io.Writer) {
	name := executableName()
	fmt.Fprintf(w, "Usage:\n")
	fmt.Fprintf(w, "  sudo %s -domains domains.txt -nameservers resolvers.txt [-interface eth0]\n\n", name)
	fmt.Fprintf(w, "Fast defaults are enabled: adaptive traffic, adaptive TX batching, JSON output,\n")
	fmt.Fprintf(w, "5 retries, 1s retry timeout, and a 524288 unresolved-domain window.\n\n")
	fmt.Fprintf(w, "Examples:\n")
	fmt.Fprintf(w, "  sudo %s -domains domains.txt -nameservers resolvers.txt\n", name)
	fmt.Fprintf(w, "  sudo %s -domains domains.txt -nameservers resolvers.txt -metrics-file metrics.json\n", name)
	fmt.Fprintf(w, "  sudo %s -doctor -domains domains.txt -nameservers resolvers.txt\n", name)
	fmt.Fprintf(w, "  sudo %s -domains domains.txt -nameservers resolvers.txt -quiet -summary json\n\n", name)
	fmt.Fprintf(w, "Common flags:\n")
	fmt.Fprintf(w, "  -resolve-mode <mode>  recursive or iterative. Iterative uses AF_XDP root-hint walking.\n")
	fmt.Fprintf(w, "  -domains <file>       Domain list to query, one name per line.\n")
	fmt.Fprintf(w, "  -domain <name>        Query one domain instead of a file.\n")
	fmt.Fprintf(w, "  -nameservers <file>   Resolver list, one IPv4 resolver per line.\n")
	fmt.Fprintf(w, "  -interface <name>     Network interface. Auto-discovered when omitted.\n")
	fmt.Fprintf(w, "  -xdp-mode <mode>      generic, driver, or auto. Default: generic.\n")
	fmt.Fprintf(w, "  -doctor               Run setup, input, resolver, AF_XDP, and BPF checks.\n")
	fmt.Fprintf(w, "  -maxbatch <n>         Max unresolved-domain window. Default: 524288.\n")
	fmt.Fprintf(w, "  -max-retries <n>      Maximum retries per domain. Default: 5.\n")
	fmt.Fprintf(w, "  -output <file>        Result file. Default: results.jsonl. Empty disables output.\n")
	fmt.Fprintf(w, "  -output-mode <mode>   json or names. Default: json.\n")
	fmt.Fprintf(w, "  -metrics-file <file>  Write JSON runtime metrics and throughput counters.\n")
	fmt.Fprintf(w, "  -summary <mode>       text, json, or none. Default: text.\n")
	fmt.Fprintf(w, "  -progress <mode>      auto, plain, or none. Default: auto.\n")
	fmt.Fprintf(w, "  -config <file>        Load YAML or JSON config.\n")
	fmt.Fprintf(w, "  -quiet                Suppress progress and routine logs.\n")
	fmt.Fprintf(w, "  -version              Show version information.\n")
	fmt.Fprintf(w, "  -advanced-help        Show all tuning, profiling, and compatibility flags.\n")
}

func printAdvancedUsage(w io.Writer) {
	fmt.Fprintf(w, "Usage:\n")
	fmt.Fprintf(w, "  sudo %s -domains domains.txt -nameservers resolvers.txt [flags]\n", executableName())
	printFlagGroup(w, "Input", "domains", "domain", "nameservers", "config", "generate-config")
	printFlagGroup(w, "Network", "interface", "queue", "srcmac", "dstmac", "srcip", "xdp-mode")
	printFlagGroup(w, "Output", "output", "output-mode", "metrics-file", "summary", "show-effective-config")
	printFlagGroup(w, "Progress and logs", "progress", "quiet", "verbose", "loglevel", "stats-interval", "color")
	printFlagGroup(w, "Query", "resolve-mode", "max-retries", "retries", "retry-timeout", "iterative-workers", "iterative-timeout", "iterative-max-depth", "iterative-qname-minimize", "iterative-cname", "iterative-authority-fanout", "iterative-hedge-delay", "iterative-zone-rtt", "iterative-referral-immediate-servers")
	printFlagGroup(w, "Performance", "maxbatch", "inflight", "poll", "tx-batch-adaptive", "tx-batch-min", "tx-batch-start", "tx-batch-max", "tx-coalesce-duration", "tx-coalesce-min")
	printFlagGroup(w, "Adaptive controller", "adaptive", "adaptive-goal", "adaptive-min-inflight", "adaptive-start-inflight", "adaptive-max-inflight", "adaptive-increase", "adaptive-decrease", "adaptive-interval", "adaptive-queue-high", "adaptive-retry-high", "adaptive-answer-low", "adaptive-ewma-alpha", "adaptive-useful-scoring", "adaptive-retry-budget", "adaptive-resolver-ucb", "adaptive-dynamic-retry", "adaptive-retry-variance", "adaptive-min-retry", "adaptive-max-retry", "adaptive-retry-rtt-scale", "adaptive-trace-file")
	printFlagGroup(w, "Profiling and checks", "doctor", "dry-run", "perf-timings", "pprof", "cpuprofile", "memprofile", "version", "advanced-help")
}

func main() {
	// Support environment variables
	if envInterface := os.Getenv("PUGDNS_INTERFACE"); envInterface != "" {
		os.Args = append(os.Args, "-interface", envInterface)
	}
	if envNameservers := os.Getenv("PUGDNS_NAMESERVERS"); envNameservers != "" {
		os.Args = append(os.Args, "-nameservers", envNameservers)
	}

	config := DefaultConfig()

	// File inputs
	domainsFile := flag.String("domains", "", "File containing domains to query (one per line)")
	nameserversFile := flag.String("nameservers", "", "File containing nameservers to use (one per line)")
	configFile := flag.String("config", "", "Configuration file (YAML or JSON)")

	// Operation modes
	showVersion := flag.Bool("version", false, "Show version information")
	generateConfig := flag.String("generate-config", "", "Generate example configuration file")
	advancedHelp := flag.Bool("advanced-help", false, "Show all tuning, profiling, and compatibility flags")
	doctor := flag.Bool("doctor", false, "Run setup, input, resolver, AF_XDP, and BPF checks without scanning")
	showEffectiveConfig := flag.Bool("show-effective-config", false, "Print merged defaults, config file, flags, and inferred values as JSON")
	pprofEnabled := flag.Bool("pprof", false, "Enable pprof debugging server on localhost:6060")
	cpuProfile := flag.String("cpuprofile", "", "Write CPU profile to this file")
	memProfile := flag.String("memprofile", "", "Write heap profile to this file at shutdown")
	flag.BoolVar(&config.DryRun, "dry-run", config.DryRun, "Validate configuration without sending packets")

	// Display options
	logLevel := flag.String("loglevel", "info", "Set log level (debug, info, warn, error)")
	flag.BoolVar(&config.Verbose, "verbose", config.Verbose, "Enable verbose logging")
	flag.BoolVar(&config.Quiet, "quiet", config.Quiet, "Suppress progress and routine logs")
	flag.StringVar(&config.StatsInterval, "stats-interval", config.StatsInterval, "Statistics update interval (e.g., 2s, 500ms)")
	flag.StringVar(&config.ProgressMode, "progress", config.ProgressMode, "Progress display: auto, plain, or none")
	flag.StringVar(&config.SummaryMode, "summary", config.SummaryMode, "Final summary: text, json, or none")
	flag.StringVar(&config.ColorMode, "color", config.ColorMode, "Color output: auto, always, or never")
	flag.BoolVar(&config.PerfTimings, "perf-timings", config.PerfTimings, "Enable lightweight per-stage timing counters")

	// Network configuration
	flag.StringVar(&config.NIC, "interface", config.NIC, "Network interface")
	flag.IntVar(&config.QueueID, "queue", config.QueueID, "Interface queue ID")
	flag.StringVar(&config.SrcMAC, "srcmac", config.SrcMAC, "Source MAC (optional, uses interface MAC if empty)")
	flag.StringVar(&config.DstMAC, "dstmac", config.DstMAC, "Destination MAC (optional, resolves via ARP if empty)")
	flag.StringVar(&config.SrcIP, "srcip", config.SrcIP, "Source IP (optional, uses interface IP if empty)")
	flag.StringVar(&config.XDPMode, "xdp-mode", config.XDPMode, "XDP attach mode: auto, driver, or generic")

	// Query configuration
	flag.StringVar(&config.DomainName, "domain", config.DomainName, "Single domain to query (overridden by -domains)")
	flag.StringVar(&config.ResolveMode, "resolve-mode", config.ResolveMode, "Resolution mode: recursive or iterative")
	flag.DurationVar(&config.RetryTimeout, "retry-timeout", config.RetryTimeout, "Retry timeout")
	flag.IntVar(&config.Retries, "retries", config.Retries, "Retries per domain")
	flag.IntVar(&config.Retries, "max-retries", config.Retries, "Maximum retries per domain")
	flag.IntVar(&config.IterativeWorkers, "iterative-workers", config.IterativeWorkers, "Iterative resolver worker count")
	flag.DurationVar(&config.IterativeTimeout, "iterative-timeout", config.IterativeTimeout, "Per-authority iterative query timeout")
	flag.IntVar(&config.IterativeMaxDepth, "iterative-max-depth", config.IterativeMaxDepth, "Maximum iterative referral/CNAME depth")
	flag.BoolVar(&config.IterativeQnameMinimize, "iterative-qname-minimize", config.IterativeQnameMinimize, "Enable QNAME minimization in iterative mode")
	flag.StringVar(&config.IterativeCNAMEMode, "iterative-cname", config.IterativeCNAMEMode, "Iterative CNAME handling: stop or chase")
	flag.IntVar(&config.IterativeAuthorityFanout, "iterative-authority-fanout", config.IterativeAuthorityFanout, "Maximum authority servers queried per iterative zone cut (0 queries all)")
	flag.DurationVar(&config.IterativeHedgeDelay, "iterative-hedge-delay", config.IterativeHedgeDelay, "Delay before launching each additional iterative authority hedge (0 launches all immediately)")
	flag.BoolVar(&config.IterativeZoneRTT, "iterative-zone-rtt", config.IterativeZoneRTT, "Track zone-specific authority RTT state in addition to global server RTT")
	flag.IntVar(&config.IterativeReferralImmediateServers, "iterative-referral-immediate-servers", config.IterativeReferralImmediateServers, "Usable no-glue NS addresses required before querying the delegated zone (0 waits for all)")

	// Performance tuning
	flag.IntVar(&config.MaxBatchSize, "maxbatch", config.MaxBatchSize, "Max XDP TX batch size")
	flag.IntVar(&config.InFlightLimit, "inflight", config.InFlightLimit, "Max unresolved domains in flight (default: maxbatch)")
	flag.IntVar(&config.PollTimeoutMs, "poll", config.PollTimeoutMs, "XDP socket poll timeout (ms)")
	flag.BoolVar(&config.TxBatchAdaptive, "tx-batch-adaptive", config.TxBatchAdaptive, "Enable adaptive AF_XDP TX descriptor batch sizing")
	flag.IntVar(&config.TxBatchMin, "tx-batch-min", config.TxBatchMin, "Adaptive TX batch minimum")
	flag.IntVar(&config.TxBatchStart, "tx-batch-start", config.TxBatchStart, "Adaptive TX batch starting target (default: derived from ring)")
	flag.IntVar(&config.TxBatchMax, "tx-batch-max", config.TxBatchMax, "Adaptive TX batch maximum (default: half TX ring)")
	flag.DurationVar(&config.TxCoalesceDuration, "tx-coalesce-duration", config.TxCoalesceDuration, "Wait this long for more queued packets before TX (0 disables)")
	flag.IntVar(&config.TxCoalesceMin, "tx-coalesce-min", config.TxCoalesceMin, "Minimum queued packets targeted by TX coalescing")
	flag.BoolVar(&config.AdaptiveTraffic, "adaptive", config.AdaptiveTraffic, "Enable adaptive traffic controller")
	flag.IntVar(&config.AdaptiveMinInFlight, "adaptive-min-inflight", config.AdaptiveMinInFlight, "Adaptive controller minimum in-flight domains")
	flag.IntVar(&config.AdaptiveStartInFlight, "adaptive-start-inflight", config.AdaptiveStartInFlight, "Adaptive controller starting in-flight domains (default: goal-specific)")
	flag.IntVar(&config.AdaptiveMaxInFlight, "adaptive-max-inflight", config.AdaptiveMaxInFlight, "Adaptive controller maximum in-flight domains (default: inflight)")
	flag.IntVar(&config.AdaptiveIncreaseStep, "adaptive-increase", config.AdaptiveIncreaseStep, "Adaptive controller minimum increase step")
	flag.Float64Var(&config.AdaptiveDecrease, "adaptive-decrease", config.AdaptiveDecrease, "Adaptive controller multiplicative decrease factor")
	flag.DurationVar(&config.AdaptiveInterval, "adaptive-interval", config.AdaptiveInterval, "Adaptive controller evaluation interval")
	flag.Float64Var(&config.AdaptiveQueueHigh, "adaptive-queue-high", config.AdaptiveQueueHigh, "Adaptive controller packet queue high watermark ratio")
	flag.Float64Var(&config.AdaptiveRetryHigh, "adaptive-retry-high", config.AdaptiveRetryHigh, "Adaptive controller high retry ratio threshold")
	flag.Float64Var(&config.AdaptiveAnswerLow, "adaptive-answer-low", config.AdaptiveAnswerLow, "Adaptive controller low answer ratio threshold")
	flag.StringVar(&config.AdaptiveGoal, "adaptive-goal", config.AdaptiveGoal, "Adaptive goal: throughput, balanced, or yield")
	flag.Float64Var(&config.AdaptiveEwmaAlpha, "adaptive-ewma-alpha", config.AdaptiveEwmaAlpha, "Adaptive EWMA alpha")
	flag.StringVar(&config.AdaptiveTraceFile, "adaptive-trace-file", config.AdaptiveTraceFile, "Write adaptive controller decision JSONL trace to this file")
	flag.BoolVar(&config.AdaptiveUsefulScoring, "adaptive-useful-scoring", config.AdaptiveUsefulScoring, "Enable useful-RX weighted adaptive in-flight scoring")
	flag.BoolVar(&config.AdaptiveRetryBudget, "adaptive-retry-budget", config.AdaptiveRetryBudget, "Enable dynamic adaptive retry budget scaling")
	flag.BoolVar(&config.AdaptiveResolverUCB, "adaptive-resolver-ucb", config.AdaptiveResolverUCB, "Enable UCB-style adaptive resolver exploration")
	flag.BoolVar(&config.AdaptiveDynamicRetry, "adaptive-dynamic-retry", config.AdaptiveDynamicRetry, "Enable adaptive resolver RTT-based retry timeout")
	flag.BoolVar(&config.AdaptiveRetryVariance, "adaptive-retry-variance", config.AdaptiveRetryVariance, "Enable RTT-variance guard for adaptive retry timeout")
	flag.DurationVar(&config.AdaptiveMinRetry, "adaptive-min-retry", config.AdaptiveMinRetry, "Adaptive minimum retry timeout")
	flag.DurationVar(&config.AdaptiveMaxRetry, "adaptive-max-retry", config.AdaptiveMaxRetry, "Adaptive maximum retry timeout")
	flag.Float64Var(&config.AdaptiveRetryRttScale, "adaptive-retry-rtt-scale", config.AdaptiveRetryRttScale, "Adaptive retry timeout RTT multiplier")

	// Output configuration
	flag.StringVar(&config.OutputFile, "output", config.OutputFile, "File to save results")
	flag.StringVar(&config.OutputMode, "output-mode", config.OutputMode, "Output format: json or names")
	flag.StringVar(&config.MetricsFile, "metrics-file", config.MetricsFile, "Write JSON runtime metrics to this file")

	flag.Usage = func() {
		printSimpleUsage(flag.CommandLine.Output())
	}
	flag.Parse()
	summaryExplicit := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "summary" {
			summaryExplicit = true
		}
	})

	if *advancedHelp {
		printAdvancedUsage(os.Stdout)
		os.Exit(0)
	}

	// Handle version flag
	if *showVersion {
		fmt.Printf("PugDNS version %s\nBuild time: %s\nGit commit: %s\n", Version, BuildTime, GitCommit)
		os.Exit(0)
	}

	// Handle generate-config flag
	if *generateConfig != "" {
		if err := GenerateExampleConfig(*generateConfig); err != nil {
			fmt.Fprintf(os.Stderr, "Error generating config file: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Example configuration written to %s\n", *generateConfig)
		os.Exit(0)
	}

	// Load configuration from file if specified
	if *configFile != "" {
		fileConfig, err := LoadConfigFile(*configFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading config file: %v\n", err)
			os.Exit(1)
		}
		// Command-line flags override config file values
		savedFlags := *config
		*config = *fileConfig
		// Restore command-line overrides
		flag.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "interface":
				config.NIC = savedFlags.NIC
			case "queue":
				config.QueueID = savedFlags.QueueID
			case "srcmac":
				config.SrcMAC = savedFlags.SrcMAC
			case "dstmac":
				config.DstMAC = savedFlags.DstMAC
			case "srcip":
				config.SrcIP = savedFlags.SrcIP
			case "xdp-mode":
				config.XDPMode = savedFlags.XDPMode
			case "domain":
				config.DomainName = savedFlags.DomainName
			case "resolve-mode":
				config.ResolveMode = savedFlags.ResolveMode
			case "verbose":
				config.Verbose = savedFlags.Verbose
			case "quiet":
				config.Quiet = savedFlags.Quiet
			case "progress":
				config.ProgressMode = savedFlags.ProgressMode
			case "summary":
				config.SummaryMode = savedFlags.SummaryMode
			case "color":
				config.ColorMode = savedFlags.ColorMode
			case "stats-interval":
				config.StatsInterval = savedFlags.StatsInterval
			case "metrics-file":
				config.MetricsFile = savedFlags.MetricsFile
			case "perf-timings":
				config.PerfTimings = savedFlags.PerfTimings
			case "output":
				config.OutputFile = savedFlags.OutputFile
			case "output-mode":
				config.OutputMode = savedFlags.OutputMode
			case "dry-run":
				config.DryRun = savedFlags.DryRun
			case "retries", "max-retries":
				config.Retries = savedFlags.Retries
			case "retry-timeout":
				config.RetryTimeout = savedFlags.RetryTimeout
			case "iterative-workers":
				config.IterativeWorkers = savedFlags.IterativeWorkers
			case "iterative-timeout":
				config.IterativeTimeout = savedFlags.IterativeTimeout
			case "iterative-max-depth":
				config.IterativeMaxDepth = savedFlags.IterativeMaxDepth
			case "iterative-qname-minimize":
				config.IterativeQnameMinimize = savedFlags.IterativeQnameMinimize
			case "iterative-cname":
				config.IterativeCNAMEMode = savedFlags.IterativeCNAMEMode
			case "iterative-authority-fanout":
				config.IterativeAuthorityFanout = savedFlags.IterativeAuthorityFanout
			case "iterative-hedge-delay":
				config.IterativeHedgeDelay = savedFlags.IterativeHedgeDelay
			case "iterative-zone-rtt":
				config.IterativeZoneRTT = savedFlags.IterativeZoneRTT
			case "maxbatch":
				config.MaxBatchSize = savedFlags.MaxBatchSize
			case "inflight":
				config.InFlightLimit = savedFlags.InFlightLimit
			case "poll":
				config.PollTimeoutMs = savedFlags.PollTimeoutMs
			case "tx-batch-adaptive":
				config.TxBatchAdaptive = savedFlags.TxBatchAdaptive
			case "tx-batch-min":
				config.TxBatchMin = savedFlags.TxBatchMin
			case "tx-batch-start":
				config.TxBatchStart = savedFlags.TxBatchStart
			case "tx-batch-max":
				config.TxBatchMax = savedFlags.TxBatchMax
			case "tx-coalesce-duration":
				config.TxCoalesceDuration = savedFlags.TxCoalesceDuration
			case "tx-coalesce-min":
				config.TxCoalesceMin = savedFlags.TxCoalesceMin
			case "adaptive":
				config.AdaptiveTraffic = savedFlags.AdaptiveTraffic
			case "adaptive-min-inflight":
				config.AdaptiveMinInFlight = savedFlags.AdaptiveMinInFlight
			case "adaptive-start-inflight":
				config.AdaptiveStartInFlight = savedFlags.AdaptiveStartInFlight
			case "adaptive-max-inflight":
				config.AdaptiveMaxInFlight = savedFlags.AdaptiveMaxInFlight
			case "adaptive-increase":
				config.AdaptiveIncreaseStep = savedFlags.AdaptiveIncreaseStep
			case "adaptive-decrease":
				config.AdaptiveDecrease = savedFlags.AdaptiveDecrease
			case "adaptive-interval":
				config.AdaptiveInterval = savedFlags.AdaptiveInterval
			case "adaptive-queue-high":
				config.AdaptiveQueueHigh = savedFlags.AdaptiveQueueHigh
			case "adaptive-retry-high":
				config.AdaptiveRetryHigh = savedFlags.AdaptiveRetryHigh
			case "adaptive-answer-low":
				config.AdaptiveAnswerLow = savedFlags.AdaptiveAnswerLow
			case "adaptive-goal":
				config.AdaptiveGoal = savedFlags.AdaptiveGoal
			case "adaptive-ewma-alpha":
				config.AdaptiveEwmaAlpha = savedFlags.AdaptiveEwmaAlpha
			case "adaptive-trace-file":
				config.AdaptiveTraceFile = savedFlags.AdaptiveTraceFile
			case "adaptive-useful-scoring":
				config.AdaptiveUsefulScoring = savedFlags.AdaptiveUsefulScoring
			case "adaptive-retry-budget":
				config.AdaptiveRetryBudget = savedFlags.AdaptiveRetryBudget
			case "adaptive-resolver-ucb":
				config.AdaptiveResolverUCB = savedFlags.AdaptiveResolverUCB
			case "adaptive-dynamic-retry":
				config.AdaptiveDynamicRetry = savedFlags.AdaptiveDynamicRetry
			case "adaptive-retry-variance":
				config.AdaptiveRetryVariance = savedFlags.AdaptiveRetryVariance
			case "adaptive-min-retry":
				config.AdaptiveMinRetry = savedFlags.AdaptiveMinRetry
			case "adaptive-max-retry":
				config.AdaptiveMaxRetry = savedFlags.AdaptiveMaxRetry
			case "adaptive-retry-rtt-scale":
				config.AdaptiveRetryRttScale = savedFlags.AdaptiveRetryRttScale
			}
		})
	}

	if config.Quiet {
		config.ProgressMode = "none"
		if !summaryExplicit {
			config.SummaryMode = "none"
		}
	}
	configureColorMode(config.ColorMode)
	appLogger.SetLevel(LogLevelFromString(*logLevel))
	if config.Quiet {
		appLogger.SetLevel(ERROR)
	}
	performanceEnabled.Store(config.Verbose || config.PerfTimings)

	// Auto-discover interface if not specified
	if config.NIC == "" {
		appLogger.Info("Interface not specified, attempting to auto-discover...")
		discoveredInterface, err := findDefaultInterface()
		if err != nil {
			appLogger.Fatal("Failed to auto-discover interface: %v. Please specify one using the -interface flag.", err)
		}
		config.NIC = discoveredInterface
		appLogger.Success("Discovered default interface: %s", config.NIC)
	}

	if config.ResolveMode == "iterative" {
		appLogger.Info("Using AF_XDP iterative resolver mode with built-in root hints; resolver lists are ignored.")
	} else if *nameserversFile != "" {
		loadedNameservers, err := readDomainsFromFile(*nameserversFile)
		if err != nil {
			appLogger.Fatal("Error reading nameservers file '%s': %v", *nameserversFile, err)
		}
		config.Nameservers = loadedNameservers
		appLogger.Success("Loaded %d nameserver entries from %s", len(config.Nameservers), *nameserversFile)
	} else if len(config.Nameservers) > 0 {
		appLogger.Info("Using configured nameservers: %v", config.Nameservers)
	} else {
		appLogger.Fatal("Error: No nameservers loaded or defined in default config.")
	}

	if config.ResolveMode != "iterative" {
		if err := config.prepareNameservers(); err != nil {
			appLogger.Fatal("Nameserver configuration error: %v", err)
		}
		appLogger.Info("Prepared %d unique IPv4 nameservers.", len(config.nameserverIPs))
	}

	// Validate configuration
	if err := config.Validate(); err != nil {
		appLogger.Fatal("Configuration error: %v", err)
	}

	if *showEffectiveConfig {
		if err := printEffectiveConfig(config); err != nil {
			appLogger.Fatal("Failed to print effective config: %v", err)
		}
		os.Exit(0)
	}

	if *doctor || config.DryRun {
		os.Exit(runDoctor(config, *domainsFile))
	}

	if os.Geteuid() != 0 {
		log.Fatal("PugDNS requires root privileges for AF_XDP/eBPF. Please run with sudo.")
	}

	warnIfWillTruncate(config.OutputFile, "Output")
	warnIfWillTruncate(config.MetricsFile, "Metrics")

	// Initialize the sharded cache here, before any goroutines start.
	cache = NewShardedHaxMap(uint32(runtime.NumCPU()))

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	if *pprofEnabled {
		go func() {
			appLogger.Info("Starting pprof server on http://localhost:6060/debug/pprof")
			if err := http.ListenAndServe("localhost:6060", nil); err != nil {
				appLogger.Warn("Error starting pprof server: %v", err)
			}
		}()
	}

	if *cpuProfile != "" {
		file, err := os.Create(*cpuProfile)
		if err != nil {
			appLogger.Fatal("Could not create CPU profile %s: %v", *cpuProfile, err)
		}
		if err := pprof.StartCPUProfile(file); err != nil {
			file.Close()
			appLogger.Fatal("Could not start CPU profile: %v", err)
		}
		defer func() {
			pprof.StopCPUProfile()
			file.Close()
			appLogger.Info("CPU profile written to %s", *cpuProfile)
		}()
	}

	if *memProfile != "" {
		defer func() {
			runtime.GC()
			file, err := os.Create(*memProfile)
			if err != nil {
				appLogger.Warn("Could not create heap profile %s: %v", *memProfile, err)
				return
			}
			defer file.Close()
			if err := pprof.WriteHeapProfile(file); err != nil {
				appLogger.Warn("Could not write heap profile %s: %v", *memProfile, err)
				return
			}
			appLogger.Info("Heap profile written to %s", *memProfile)
		}()
	}

	shutdownChan := make(chan struct{})
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		sig := <-sigChan
		fmt.Println() // New line to clear any progress display
		appLogger.Warn("Received %v signal. Initiating graceful shutdown...", sig)
		appLogger.Info("Please wait while we clean up resources...")
		close(shutdownChan)

		// Give adequate time for cleanup
		timeout := 15 * time.Second

		<-time.After(timeout)
		appLogger.Fatal("Shutdown timeout reached after %v. Forcing exit.", timeout)
		os.Exit(1)
	}()

	link, err := netlink.LinkByName(config.NIC)
	if err != nil {
		appLogger.Fatal("couldn't find interface %s: %v", config.NIC, err)
	}

	if config.SrcIP == "" {
		addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
		if err != nil || len(addrs) == 0 {
			appLogger.Fatal("failed to get IPv4 address for interface %s: %v", config.NIC, err)
		}
		config.SrcIP = addrs[0].IP.String()
		appLogger.Info("Using source IP %s from interface %s", config.SrcIP, config.NIC)
	}

	bpfExited := make(chan struct{})
	go func() {
		defer close(bpfExited)
		BpfReceiver(config)
		appLogger.Info("BPF Receiver goroutine finished.")
	}()
	select {
	case <-startedBPF:
		appLogger.Success("BPF receiver started successfully.")
	case <-time.After(5 * time.Second):
		appLogger.Fatal("Error: Timed out waiting for BPF receiver to start.")
	}

	var totalDomainsInFile int // Declare here to be in scope for all branches

	if *domainsFile == "" && config.DomainName == "" {
		appLogger.Fatal("Error: Must provide a domain via -domain or a list via -domains")
	} else if *domainsFile != "" {
		appLogger.Info("Counting total domains in file for progress reporting...")
		var err error
		totalDomainsInFile, err = countLines(*domainsFile)
		if err != nil {
			appLogger.Fatal("Error counting lines in domains file: %v", err)
		}
		appLogger.Success("Found %d total domains.", totalDomainsInFile)
	} else {
		totalDomainsInFile = 1
	}

	opts := defaultXDPSocketOptions()
	appLogger.Info("Initializing XDP socket on interface %s queue %d", config.NIC, config.QueueID)
	xsk, err := xdp.NewSocket(link.Attrs().Index, config.QueueID, opts)
	if err != nil {
		appLogger.Fatal("Error creating XDP socket on %s queue %d: %v. Ensure driver support and sufficient privileges.", config.NIC, config.QueueID, err)
	}
	defer func() {
		appLogger.Info("Closing XDP socket...")
		xsk.Close()
		appLogger.Success("XDP socket closed.")
	}()

	// Create error grouper for smart error categorization
	errorGrouper := NewErrorGrouper()

	appLogger.Info("Starting packet transmission process...")
	if config.ResolveMode == "iterative" {
		source := domainSource{domains: []string{config.DomainName}}
		if *domainsFile != "" {
			source = domainSource{filename: *domainsFile}
		}
		err = runIterativeXDPScan(xsk, source, config, shutdownChan, totalDomainsInFile)
	} else if *domainsFile != "" {
		err = transmitPackets(xsk, domainSource{filename: *domainsFile}, config, shutdownChan, totalDomainsInFile, errorGrouper)
	} else {
		err = transmitPackets(xsk, domainSource{domains: []string{config.DomainName}}, config, shutdownChan, totalDomainsInFile, errorGrouper)
	}
	if err != nil {
		appLogger.Error("Transmission process encountered an error: %v", err)
	} else {
		appLogger.Success("Transmission process completed.")
	}

	appLogger.Info("Signaling BPF receiver to stop...")
	close(stopper)
	appLogger.Info("Waiting for BPF receiver to exit gracefully...")
	select {
	case <-bpfExited:
		appLogger.Success("BPF receiver exited.")
	case <-time.After(5 * time.Second):
		appLogger.Warn("Timed out waiting for BPF receiver to exit.")
	}

	// Display error summary if any errors occurred
	if errorSummary := errorGrouper.GetSummary(); errorSummary != "" {
		fmt.Fprint(os.Stderr, errorSummary)
	}

	appLogger.Success("PugDNS finished successfully")
}

// --- Performance Analysis Utilities ---

func recordTiming(name string, d time.Duration) {
	if !performanceEnabled.Load() {
		return
	}
	performanceMutex.Lock()
	total, ok := performanceTimings[name]
	if !ok {
		total = &atomic.Uint64{}
		performanceTimings[name] = total
	}
	count, ok := performanceCounts[name]
	if !ok {
		count = &atomic.Uint64{}
		performanceCounts[name] = count
	}
	performanceMutex.Unlock()

	total.Add(uint64(d.Nanoseconds()))
	count.Add(1)
}

func timeOperation(name string) func() {
	if !performanceEnabled.Load() {
		return func() {}
	}
	start := time.Now()
	return func() {
		recordTiming(name, time.Since(start))
	}
}

type operationMetric struct {
	Name                     string  `json:"name"`
	TotalNanoseconds         uint64  `json:"total_nanoseconds"`
	Count                    uint64  `json:"count"`
	AverageNanoseconds       uint64  `json:"average_nanoseconds"`
	PercentOfInstrumentedCPU float64 `json:"percent_of_instrumented_cpu"`
}

type runtimeMetricsReport struct {
	Version    string    `json:"version"`
	BuildTime  string    `json:"build_time"`
	GitCommit  string    `json:"git_commit"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`

	DurationSeconds float64 `json:"duration_seconds"`

	Config struct {
		ResolveMode           string `json:"resolve_mode"`
		Interface             string `json:"interface"`
		QueueID               int    `json:"queue_id"`
		Retries               int    `json:"retries"`
		RetryTimeout          string `json:"retry_timeout"`
		MaxBatchSize          int    `json:"max_batch_size"`
		InFlightLimit         int    `json:"inflight_limit"`
		PollTimeoutMs         int    `json:"poll_timeout_ms"`
		TxBatchAdaptive       bool   `json:"tx_batch_adaptive"`
		TxBatchMin            int    `json:"tx_batch_min"`
		TxBatchStart          int    `json:"tx_batch_start"`
		TxBatchMax            int    `json:"tx_batch_max"`
		TxCoalesceDuration    string `json:"tx_coalesce_duration"`
		TxCoalesceMin         int    `json:"tx_coalesce_min"`
		NameserverCount       int    `json:"nameserver_count"`
		OutputEnabled         bool   `json:"output_enabled"`
		OutputMode            string `json:"output_mode"`
		AdaptiveTraffic       bool   `json:"adaptive_traffic"`
		AdaptiveGoal          string `json:"adaptive_goal"`
		AdaptiveUsefulScoring bool   `json:"adaptive_useful_scoring"`
		AdaptiveRetryBudget   bool   `json:"adaptive_retry_budget"`
		AdaptiveResolverUCB   bool   `json:"adaptive_resolver_ucb"`
		AdaptiveRetry         struct {
			Dynamic     bool    `json:"dynamic"`
			Variance    bool    `json:"variance"`
			MinTimeout  string  `json:"min_timeout"`
			MaxTimeout  string  `json:"max_timeout"`
			RTTScale    float64 `json:"rtt_scale"`
			TraceFile   string  `json:"trace_file,omitempty"`
			EWMAAlpha   float64 `json:"ewma_alpha"`
			RetryBudget int     `json:"retry_budget"`
		} `json:"adaptive_retry"`
		PerfTimings bool `json:"perf_timings"`
	} `json:"config"`

	Domains struct {
		Input       int    `json:"input"`
		Unique      uint64 `json:"unique"`
		Processed   uint64 `json:"processed"`
		Successful  int64  `json:"successful"`
		Failed      int    `json:"failed"`
		Skipped     int64  `json:"skipped"`
		WriteErrors int64  `json:"write_errors"`
	} `json:"domains"`

	QueryEfficiency struct {
		FirstAttemptSuccesses   uint64  `json:"first_attempt_successes"`
		FirstAttemptSuccessPct  float64 `json:"first_attempt_success_pct"`
		DomainsRequiringRetry   uint64  `json:"domains_requiring_retry"`
		DomainsRetryPct         float64 `json:"domains_retry_pct"`
		TotalRetryAttempts      uint64  `json:"total_retry_attempts"`
		AveragePacketsPerDomain float64 `json:"average_packets_per_domain"`
	} `json:"query_efficiency"`

	Tx struct {
		InitialPacketsQueued uint64 `json:"initial_packets_queued"`
		RetryPacketsQueued   uint64 `json:"retry_packets_queued"`
		PreparationErrors    uint64 `json:"preparation_errors"`
		Polls                uint64 `json:"polls"`
		PollErrors           uint64 `json:"poll_errors"`
		Completions          uint64 `json:"completions"`
		DescriptorStarves    uint64 `json:"descriptor_starves"`
		SubmittedPackets     uint64 `json:"submitted_packets"`
		FrameBytes           uint64 `json:"frame_bytes"`
		InitialFrameBytes    uint64 `json:"initial_frame_bytes"`
		RetryFrameBytes      uint64 `json:"retry_frame_bytes"`
		PartialSubmissions   uint64 `json:"partial_submissions"`
		PacketQueueHighWater int64  `json:"packet_queue_high_water"`
	} `json:"tx"`

	Rx struct {
		RingbufRecords       uint64  `json:"ringbuf_records"`
		RingbufBytes         uint64  `json:"ringbuf_bytes"`
		DNSPayloadBytes      uint64  `json:"dns_payload_bytes"`
		FrameBytes           uint64  `json:"frame_bytes"`
		UsefulFrameBytes     uint64  `json:"useful_frame_bytes"`
		AverageDNSPayloadLen float64 `json:"average_dns_payload_len"`
		MalformedRecords     uint64  `json:"malformed_records"`
		NameParseFailures    uint64  `json:"name_parse_failures"`
		CacheWrites          uint64  `json:"cache_writes"`
		BPFRingbufDrops      uint64  `json:"bpf_ringbuf_drops"`
		UserSpaceDrops       uint64  `json:"userspace_drops"`
	} `json:"rx"`

	Throughput struct {
		TxMegabytes                float64 `json:"tx_megabytes"`
		TxGigabytes                float64 `json:"tx_gigabytes"`
		TxMegabytesPerSecond       float64 `json:"tx_megabytes_per_second"`
		TxGigabytesPerSecond       float64 `json:"tx_gigabytes_per_second"`
		RxMegabytes                float64 `json:"rx_megabytes"`
		RxGigabytes                float64 `json:"rx_gigabytes"`
		RxMegabytesPerSecond       float64 `json:"rx_megabytes_per_second"`
		RxGigabytesPerSecond       float64 `json:"rx_gigabytes_per_second"`
		TotalMegabytes             float64 `json:"total_megabytes"`
		TotalGigabytes             float64 `json:"total_gigabytes"`
		TotalMegabytesPerSecond    float64 `json:"total_megabytes_per_second"`
		TotalGigabytesPerSecond    float64 `json:"total_gigabytes_per_second"`
		UsefulRxMegabytesPerSecond float64 `json:"useful_rx_megabytes_per_second"`
		WastedTxMegabytesPerSecond float64 `json:"wasted_tx_megabytes_per_second"`
		AnswersPerTxPacket         float64 `json:"answers_per_tx_packet"`
		RetryTxRatio               float64 `json:"retry_tx_ratio"`
	} `json:"throughput"`

	Adaptive adaptiveControllerSnapshot `json:"adaptive"`
	TxBatch  txBatchSnapshot            `json:"tx_batch"`

	ResolverSummary struct {
		SelectionEntropy           float64 `json:"selection_entropy"`
		NormalizedSelectionEntropy float64 `json:"normalized_selection_entropy"`
		ResolversWithAnswers       int     `json:"resolvers_with_answers"`
		ResolversInCooldown        int     `json:"resolvers_in_cooldown"`
		ResolverUCBScale           float64 `json:"resolver_ucb_scale"`
	} `json:"resolver_summary"`

	Resolvers []resolverStatsSnapshot `json:"resolvers,omitempty"`

	Manager struct {
		ResponseNotificationsQueued    uint64 `json:"response_notifications_queued"`
		ResponseNotificationsDropped   uint64 `json:"response_notifications_dropped"`
		ResponseNotificationsProcessed uint64 `json:"response_notifications_processed"`
		RetryDeadlinesScheduled        uint64 `json:"retry_deadlines_scheduled"`
		RetryDeadlinesPopped           uint64 `json:"retry_deadlines_popped"`
		RetryDeadlinesStale            uint64 `json:"retry_deadlines_stale"`
		RetryDeadlineCacheHits         uint64 `json:"retry_deadline_cache_hits"`
		RetryDeadlinesDeferred         uint64 `json:"retry_deadlines_deferred"`
	} `json:"manager"`

	XDP struct {
		Filled                 uint64 `json:"filled"`
		Received               uint64 `json:"received"`
		Transmitted            uint64 `json:"transmitted"`
		Completed              uint64 `json:"completed"`
		RxDropped              uint64 `json:"rx_dropped"`
		RxInvalidDescriptors   uint64 `json:"rx_invalid_descriptors"`
		TxInvalidDescriptors   uint64 `json:"tx_invalid_descriptors"`
		RxRingFull             uint64 `json:"rx_ring_full"`
		RxFillRingEmptyDescs   uint64 `json:"rx_fill_ring_empty_descs"`
		TxRingEmptyDescriptors uint64 `json:"tx_ring_empty_descriptors"`
	} `json:"xdp"`

	GoRuntime struct {
		NumCPU          int    `json:"num_cpu"`
		GOMAXPROCS      int    `json:"gomaxprocs"`
		AllocBytes      uint64 `json:"alloc_bytes"`
		TotalAllocBytes uint64 `json:"total_alloc_bytes"`
		SysBytes        uint64 `json:"sys_bytes"`
		HeapAllocBytes  uint64 `json:"heap_alloc_bytes"`
		NumGC           uint32 `json:"num_gc"`
	} `json:"go_runtime"`

	Operations []operationMetric `json:"operations,omitempty"`
}

func performanceStatsSnapshot() []operationMetric {
	performanceMutex.Lock()
	timingsSnapshot := make(map[string]uint64)
	countsSnapshot := make(map[string]uint64)
	var totalTimeNs uint64

	for name, val := range performanceTimings {
		ns := val.Load()
		timingsSnapshot[name] = ns
		totalTimeNs += ns
	}
	for name, val := range performanceCounts {
		countsSnapshot[name] = val.Load()
	}
	performanceMutex.Unlock()

	if totalTimeNs == 0 {
		return nil
	}

	statsList := make([]operationMetric, 0, len(timingsSnapshot))
	for name, ns := range timingsSnapshot {
		count := countsSnapshot[name]
		if count == 0 {
			continue
		}
		statsList = append(statsList, operationMetric{
			Name:                     name,
			TotalNanoseconds:         ns,
			Count:                    count,
			AverageNanoseconds:       ns / count,
			PercentOfInstrumentedCPU: (float64(ns) / float64(totalTimeNs)) * 100,
		})
	}

	sort.Slice(statsList, func(i, j int) bool {
		return statsList[i].PercentOfInstrumentedCPU > statsList[j].PercentOfInstrumentedCPU
	})

	return statsList
}

func printPerformanceReport(config *Config) {
	statsList := performanceStatsSnapshot()
	if len(statsList) == 0 {
		return
	}

	appLogger.Info("--- Performance Analysis ---")
	for _, stat := range statsList {
		appLogger.Info("%-20s: %6.2f%% | Avg: %-15s | Calls: %d",
			stat.Name,
			stat.PercentOfInstrumentedCPU,
			time.Duration(stat.AverageNanoseconds),
			stat.Count,
		)
	}
}

func percent(part, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(part) / float64(total) * 100
}

func megabytes(bytes uint64) float64 {
	return float64(bytes) / 1_000_000
}

func gigabytes(bytes uint64) float64 {
	return float64(bytes) / 1_000_000_000
}

func megabytesPerSecond(bytes uint64, seconds float64) float64 {
	if seconds <= 0 {
		return 0
	}
	return megabytes(bytes) / seconds
}

func gigabytesPerSecond(bytes uint64, seconds float64) float64 {
	if seconds <= 0 {
		return 0
	}
	return gigabytes(bytes) / seconds
}

func buildRuntimeMetricsReport(config *Config, startedAt time.Time, totalDomainsInFile int, savedCount int64, skippedCount int64, errorCount int64, failedDomains int, finalStats xdp.Stats, controller *adaptiveTrafficController, resolverTracker *resolverTracker) runtimeMetricsReport {
	finishedAt := time.Now()
	durationSeconds := finishedAt.Sub(startedAt).Seconds()
	uniqueDomains := atomic.LoadUint64(&totalUniqueDomains)
	firstAttempts := atomic.LoadUint64(&firstAttemptSuccesses)
	retryDomains := atomic.LoadUint64(&domainsRequiringRetries)
	finalReceived := atomic.LoadUint64(&receivedPackets)
	payloadBytes := atomic.LoadUint64(&dnsPayloadBytesReceived)
	txFrameBytes := atomic.LoadUint64(&senderSubmittedBytes)
	initialTxFrameBytes := atomic.LoadUint64(&senderInitialSubmittedBytes)
	retryTxFrameBytes := atomic.LoadUint64(&senderRetrySubmittedBytes)
	rxFrameBytes := atomic.LoadUint64(&rxFrameBytesReceived)
	usefulRxBytes := atomic.LoadUint64(&usefulRxFrameBytes)
	totalFrameBytes := txFrameBytes + rxFrameBytes
	submittedPackets := atomic.LoadUint64(&senderSubmittedPackets)
	cacheWriteCount := atomic.LoadUint64(&cacheWrites)

	var avgPayloadLen float64
	if finalReceived > 0 {
		avgPayloadLen = float64(payloadBytes) / float64(finalReceived)
	}

	var avgPacketsPerDomain float64
	if uniqueDomains > 0 {
		avgPacketsPerDomain = float64(finalStats.Completed) / float64(uniqueDomains)
	}

	dropMutex.RLock()
	bpfDrops := bpfDropCount
	userDrops := userspaceDropCount
	dropMutex.RUnlock()

	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)

	report := runtimeMetricsReport{
		Version:         Version,
		BuildTime:       BuildTime,
		GitCommit:       GitCommit,
		StartedAt:       startedAt,
		FinishedAt:      finishedAt,
		DurationSeconds: durationSeconds,
		Operations:      performanceStatsSnapshot(),
	}

	report.Config.Interface = config.NIC
	report.Config.ResolveMode = config.ResolveMode
	report.Config.QueueID = config.QueueID
	report.Config.Retries = config.Retries
	report.Config.RetryTimeout = config.RetryTimeout.String()
	report.Config.MaxBatchSize = config.MaxBatchSize
	report.Config.InFlightLimit = config.InFlightLimit
	report.Config.PollTimeoutMs = config.PollTimeoutMs
	report.Config.TxBatchAdaptive = config.TxBatchAdaptive
	report.Config.TxBatchMin = config.TxBatchMin
	report.Config.TxBatchStart = config.TxBatchStart
	report.Config.TxBatchMax = config.TxBatchMax
	report.Config.TxCoalesceDuration = config.TxCoalesceDuration.String()
	report.Config.TxCoalesceMin = config.TxCoalesceMin
	report.Config.NameserverCount = len(config.Nameservers)
	report.Config.OutputEnabled = config.OutputFile != ""
	report.Config.OutputMode = config.OutputMode
	report.Config.AdaptiveTraffic = config.AdaptiveTraffic
	report.Config.AdaptiveGoal = config.AdaptiveGoal
	report.Config.AdaptiveUsefulScoring = config.AdaptiveUsefulScoring
	report.Config.AdaptiveRetryBudget = config.AdaptiveRetryBudget
	report.Config.AdaptiveResolverUCB = config.AdaptiveResolverUCB
	report.Config.AdaptiveRetry.Dynamic = config.AdaptiveTraffic && config.AdaptiveDynamicRetry
	report.Config.AdaptiveRetry.Variance = config.AdaptiveRetryVariance
	report.Config.AdaptiveRetry.MinTimeout = config.AdaptiveMinRetry.String()
	report.Config.AdaptiveRetry.MaxTimeout = config.AdaptiveMaxRetry.String()
	report.Config.AdaptiveRetry.RTTScale = config.AdaptiveRetryRttScale
	report.Config.AdaptiveRetry.TraceFile = config.AdaptiveTraceFile
	report.Config.AdaptiveRetry.EWMAAlpha = config.AdaptiveEwmaAlpha
	report.Config.AdaptiveRetry.RetryBudget = controller.RetryQueueLimit()
	report.Config.PerfTimings = config.PerfTimings

	report.Domains.Input = totalDomainsInFile
	report.Domains.Unique = uniqueDomains
	report.Domains.Processed = atomic.LoadUint64(&totalDomainsProcessed)
	report.Domains.Successful = savedCount
	report.Domains.Failed = failedDomains
	report.Domains.Skipped = skippedCount
	report.Domains.WriteErrors = errorCount

	report.QueryEfficiency.FirstAttemptSuccesses = firstAttempts
	report.QueryEfficiency.FirstAttemptSuccessPct = percent(firstAttempts, uniqueDomains)
	report.QueryEfficiency.DomainsRequiringRetry = retryDomains
	report.QueryEfficiency.DomainsRetryPct = percent(retryDomains, uniqueDomains)
	report.QueryEfficiency.TotalRetryAttempts = atomic.LoadUint64(&totalRetryAttempts)
	report.QueryEfficiency.AveragePacketsPerDomain = avgPacketsPerDomain

	report.Tx.InitialPacketsQueued = atomic.LoadUint64(&initialPacketsQueued)
	report.Tx.RetryPacketsQueued = atomic.LoadUint64(&retryPacketsQueued)
	report.Tx.PreparationErrors = atomic.LoadUint64(&packetPreparationErrors)
	report.Tx.Polls = atomic.LoadUint64(&senderPolls)
	report.Tx.PollErrors = atomic.LoadUint64(&senderPollErrors)
	report.Tx.Completions = atomic.LoadUint64(&senderCompletions)
	report.Tx.DescriptorStarves = atomic.LoadUint64(&senderDescriptorStarves)
	report.Tx.SubmittedPackets = submittedPackets
	report.Tx.FrameBytes = txFrameBytes
	report.Tx.InitialFrameBytes = initialTxFrameBytes
	report.Tx.RetryFrameBytes = retryTxFrameBytes
	report.Tx.PartialSubmissions = atomic.LoadUint64(&senderPartialSubmissions)
	report.Tx.PacketQueueHighWater = packetQueueHighWater.Load()

	report.Rx.RingbufRecords = atomic.LoadUint64(&ringbufRecordsRead)
	report.Rx.RingbufBytes = atomic.LoadUint64(&ringbufBytesRead)
	report.Rx.DNSPayloadBytes = payloadBytes
	report.Rx.FrameBytes = rxFrameBytes
	report.Rx.UsefulFrameBytes = usefulRxBytes
	report.Rx.AverageDNSPayloadLen = avgPayloadLen
	report.Rx.MalformedRecords = atomic.LoadUint64(&ringbufMalformedRecords)
	report.Rx.NameParseFailures = atomic.LoadUint64(&ringbufNameParseFailures)
	report.Rx.CacheWrites = cacheWriteCount
	report.Rx.BPFRingbufDrops = bpfDrops
	report.Rx.UserSpaceDrops = userDrops

	report.Throughput.TxMegabytes = megabytes(txFrameBytes)
	report.Throughput.TxGigabytes = gigabytes(txFrameBytes)
	report.Throughput.TxMegabytesPerSecond = megabytesPerSecond(txFrameBytes, durationSeconds)
	report.Throughput.TxGigabytesPerSecond = gigabytesPerSecond(txFrameBytes, durationSeconds)
	report.Throughput.RxMegabytes = megabytes(rxFrameBytes)
	report.Throughput.RxGigabytes = gigabytes(rxFrameBytes)
	report.Throughput.RxMegabytesPerSecond = megabytesPerSecond(rxFrameBytes, durationSeconds)
	report.Throughput.RxGigabytesPerSecond = gigabytesPerSecond(rxFrameBytes, durationSeconds)
	report.Throughput.TotalMegabytes = megabytes(totalFrameBytes)
	report.Throughput.TotalGigabytes = gigabytes(totalFrameBytes)
	report.Throughput.TotalMegabytesPerSecond = megabytesPerSecond(totalFrameBytes, durationSeconds)
	report.Throughput.TotalGigabytesPerSecond = gigabytesPerSecond(totalFrameBytes, durationSeconds)
	report.Throughput.UsefulRxMegabytesPerSecond = megabytesPerSecond(usefulRxBytes, durationSeconds)
	report.Throughput.WastedTxMegabytesPerSecond = megabytesPerSecond(retryTxFrameBytes, durationSeconds)
	report.Throughput.AnswersPerTxPacket = ratio(cacheWriteCount, submittedPackets)
	report.Throughput.RetryTxRatio = ratio(retryTxFrameBytes, txFrameBytes)
	report.Adaptive = controller.Snapshot()
	report.TxBatch = txBatchMetricsSnapshot()
	resolverSummary := resolverTracker.Summary()
	report.ResolverSummary.SelectionEntropy = resolverSummary.SelectionEntropy
	report.ResolverSummary.NormalizedSelectionEntropy = resolverSummary.NormalizedSelectionEntropy
	report.ResolverSummary.ResolversWithAnswers = resolverSummary.ResolversWithAnswers
	report.ResolverSummary.ResolversInCooldown = resolverSummary.ResolversInCooldown
	report.ResolverSummary.ResolverUCBScale = resolverSummary.ResolverUCBScale
	report.Resolvers = resolverTracker.Snapshot(25)

	report.Manager.ResponseNotificationsQueued = atomic.LoadUint64(&responseNotificationsQueued)
	report.Manager.ResponseNotificationsDropped = atomic.LoadUint64(&responseNotificationsDropped)
	report.Manager.ResponseNotificationsProcessed = atomic.LoadUint64(&responseNotificationsProcessed)
	report.Manager.RetryDeadlinesScheduled = atomic.LoadUint64(&retryDeadlinesScheduled)
	report.Manager.RetryDeadlinesPopped = atomic.LoadUint64(&retryDeadlinesPopped)
	report.Manager.RetryDeadlinesStale = atomic.LoadUint64(&retryDeadlinesStale)
	report.Manager.RetryDeadlineCacheHits = atomic.LoadUint64(&retryDeadlineCacheHits)
	report.Manager.RetryDeadlinesDeferred = atomic.LoadUint64(&retryDeadlinesDeferred)

	report.XDP.Filled = finalStats.Filled
	report.XDP.Received = finalStats.Received
	report.XDP.Transmitted = finalStats.Transmitted
	report.XDP.Completed = finalStats.Completed
	report.XDP.RxDropped = finalStats.KernelStats.Rx_dropped
	report.XDP.RxInvalidDescriptors = finalStats.KernelStats.Rx_invalid_descs
	report.XDP.TxInvalidDescriptors = finalStats.KernelStats.Tx_invalid_descs
	report.XDP.RxRingFull = finalStats.KernelStats.Rx_ring_full
	report.XDP.RxFillRingEmptyDescs = finalStats.KernelStats.Rx_fill_ring_empty_descs
	report.XDP.TxRingEmptyDescriptors = finalStats.KernelStats.Tx_ring_empty_descs

	report.GoRuntime.NumCPU = runtime.NumCPU()
	report.GoRuntime.GOMAXPROCS = runtime.GOMAXPROCS(0)
	report.GoRuntime.AllocBytes = memStats.Alloc
	report.GoRuntime.TotalAllocBytes = memStats.TotalAlloc
	report.GoRuntime.SysBytes = memStats.Sys
	report.GoRuntime.HeapAllocBytes = memStats.HeapAlloc
	report.GoRuntime.NumGC = memStats.NumGC

	return report
}

func writeRuntimeMetricsFile(filename string, report runtimeMetricsReport) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling metrics: %w", err)
	}
	data = append(data, '\n')

	if err := os.WriteFile(filename, data, 0644); err != nil {
		return fmt.Errorf("writing metrics file %s: %w", filename, err)
	}
	return nil
}

func bottleneckReporter(ctx context.Context, config *Config) {
	if !config.Verbose {
		return
	}
	appLogger.Info("Bottleneck reporter started.")
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			printPerformanceReport(config)
		}
	}
}

func sendPayloadToWriter(ctx context.Context, writeChan chan<- []byte, payload []byte) bool {
	select {
	case writeChan <- payload:
		return true
	case <-ctx.Done():
		return false
	}
}

func completeDomainResponse(ctx context.Context, domainStates *haxmap.Map[string, *DomainStatus], fqdn string, resolverIP [4]byte, fallbackResolverIndex int, resolverTracker *resolverTracker, writeChan chan<- []byte) bool {
	status, ok := domainStates.Get(fqdn)
	if !ok {
		return false
	}
	payload, ok := cache.Get(fqdn)
	if !ok {
		return false
	}
	if !sendPayloadToWriter(ctx, writeChan, payload) {
		return false
	}

	resolverIndex := status.LastResolverIndex
	sentAt := status.LastAttempt
	if fallbackResolverIndex >= 0 {
		resolverIndex = fallbackResolverIndex
		if fallbackResolverIndex == status.PreviousResolverIndex && !status.PreviousAttempt.IsZero() {
			sentAt = status.PreviousAttempt
		}
	}
	if index, ok := resolverTracker.IndexForIP(resolverIP); ok {
		switch index {
		case status.LastResolverIndex:
			resolverIndex = index
			sentAt = status.LastAttempt
		case status.PreviousResolverIndex:
			resolverIndex = index
			if !status.PreviousAttempt.IsZero() {
				sentAt = status.PreviousAttempt
			}
		}
	}
	resolverTracker.RecordAnswer(resolverIndex, time.Since(sentAt))

	status.Responded = true
	if status.AttemptsMade == 1 {
		atomic.AddUint64(&firstAttemptSuccesses, 1)
	} else if status.AttemptsMade > 1 {
		atomic.AddUint64(&domainsRequiringRetries, 1)
	}
	atomic.AddUint64(&respondedDomainsCount, 1)
	atomic.AddUint64(&totalDomainsProcessed, 1)
	domainStates.Del(fqdn)
	return true
}

func failDomain(domainStates *haxmap.Map[string, *DomainStatus], fqdn string, status *DomainStatus, failedDomainsList *[]string) bool {
	if status == nil {
		var ok bool
		status, ok = domainStates.Get(fqdn)
		if !ok {
			return false
		}
	}
	*failedDomainsList = append(*failedDomainsList, fqdn)
	atomic.AddUint64(&totalDomainsProcessed, 1)
	if status.AttemptsMade > 1 {
		atomic.AddUint64(&domainsRequiringRetries, 1)
	}
	domainStates.Del(fqdn)
	return true
}

func drainResponseNotifications(ctx context.Context, domainStates *haxmap.Map[string, *DomainStatus], responseChan <-chan ResponseEvent, resolverTracker *resolverTracker, writeChan chan<- []byte) {
	for {
		select {
		case event := <-responseChan:
			atomic.AddUint64(&responseNotificationsProcessed, 1)
			completeDomainResponse(ctx, domainStates, event.FQDN, event.ResolverIP, -1, resolverTracker, writeChan)
		default:
			return
		}
	}
}

func queueRetryPacket(ctx context.Context, domainStates *haxmap.Map[string, *DomainStatus], retryQueue *retryScheduler, packetQueue chan<- PacketInfo, packetTemplate []byte, config *Config, rng *rand.Rand, resolverTracker *resolverTracker, failedDomainsList *[]string, fqdn string, status *DomainStatus) bool {
	choice, ok := resolverTracker.Select(rng, status.LastResolverIndex, true, time.Now())
	if !ok {
		appLogger.Warn("No nameservers configured while retrying %s. Marking failed.", fqdn)
		failDomain(domainStates, fqdn, status, failedDomainsList)
		return false
	}

	nextAttempt := status.AttemptsMade + 1
	packetBytes, err := prepareSinglePacket(packetTemplate, fqdn, choice.IP, rng)
	if err != nil {
		appLogger.Warn("Error preparing retry packet for %s via %s (attempt %d): %v. Marking failed.", fqdn, choice.Address, nextAttempt, err)
		failDomain(domainStates, fqdn, status, failedDomainsList)
		return false
	}

	pktInfo := PacketInfo{Domain: fqdn, PacketBytes: packetBytes, Attempt: nextAttempt, ResolverIndex: choice.Index}
	sentAt := time.Now()
	status.PreviousResolverIndex = status.LastResolverIndex
	status.PreviousAttempt = status.LastAttempt
	status.AttemptsMade = nextAttempt
	status.LastAttempt = sentAt
	status.LastResolverIndex = choice.Index
	resolverTracker.RecordSent(choice.Index)
	retryQueue.Schedule(fqdn, nextAttempt, sentAt.Add(resolverTracker.RetryTimeout(choice.Index, config.RetryTimeout)), sentAt, choice.Index)

	if performanceEnabled.Load() {
		queueStart := time.Now()
		select {
		case packetQueue <- pktInfo:
		case <-ctx.Done():
			return false
		}
		recordTiming("Manager_PacketQueueSend", time.Since(queueStart))
	} else {
		select {
		case packetQueue <- pktInfo:
		case <-ctx.Done():
			return false
		}
	}

	atomic.AddUint64(&retryPacketsQueued, 1)
	atomic.AddUint64(&totalRetryAttempts, 1)
	observePacketQueueLen(len(packetQueue))
	return true
}

func finalizeRemainingDomains(ctx context.Context, domainStates *haxmap.Map[string, *DomainStatus], failedDomainsList *[]string, resolverTracker *resolverTracker, writeChan chan<- []byte) {
	pending := make([]string, 0, domainStates.Len())
	domainStates.ForEach(func(fqdn string, status *DomainStatus) bool {
		pending = append(pending, fqdn)
		return true
	})

	for _, fqdn := range pending {
		if _, found := cache.Get(fqdn); found {
			if status, ok := domainStates.Get(fqdn); ok {
				completeDomainResponse(ctx, domainStates, fqdn, [4]byte{}, status.LastResolverIndex, resolverTracker, writeChan)
			}
			continue
		}
		failDomain(domainStates, fqdn, nil, failedDomainsList)
	}
}

func checkAndRetryDomains(ctx context.Context, domainStates *haxmap.Map[string, *DomainStatus], retryQueue *retryScheduler, responseChan <-chan ResponseEvent, packetQueue chan<- PacketInfo, packetTemplate []byte, config *Config, rng *rand.Rand, resolverTracker *resolverTracker, retryQueueLimit int, failedDomainsList *[]string, writeChan chan<- []byte, finalDrain bool) (pendingCount int) {
	defer timeOperation("Manager_RetryCheck")()
	drainResponseNotifications(ctx, domainStates, responseChan, resolverTracker, writeChan)

	if finalDrain {
		finalizeRemainingDomains(ctx, domainStates, failedDomainsList, resolverTracker, writeChan)
		return 0
	}

	now := time.Now()
	maxRetries := config.Retries + 1
	retriesQueued := 0
	for {
		entry, ok := retryQueue.PopDue(now)
		if !ok {
			break
		}

		status, exists := domainStates.Get(entry.FQDN)
		if !exists || status.AttemptsMade != entry.Attempt {
			atomic.AddUint64(&retryDeadlinesStale, 1)
			continue
		}
		if _, found := cache.Get(entry.FQDN); found {
			atomic.AddUint64(&retryDeadlineCacheHits, 1)
			completeDomainResponse(ctx, domainStates, entry.FQDN, [4]byte{}, entry.ResolverIndex, resolverTracker, writeChan)
			continue
		}
		if status.AttemptsMade >= maxRetries {
			resolverTracker.RecordTimeout(entry.ResolverIndex, now)
			failDomain(domainStates, entry.FQDN, status, failedDomainsList)
			continue
		}
		if retriesQueued >= retryQueueLimit {
			retryQueue.Defer(entry, now.Add(25*time.Millisecond))
			break
		}
		resolverTracker.RecordTimeout(entry.ResolverIndex, now)
		if queueRetryPacket(ctx, domainStates, retryQueue, packetQueue, packetTemplate, config, rng, resolverTracker, failedDomainsList, entry.FQDN, status) {
			retriesQueued++
		}
	}

	return int(domainStates.Len())
}
