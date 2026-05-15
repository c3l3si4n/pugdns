package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/slavc/xdp"
	"github.com/vishvananda/netlink"
)

const iterativeXDPUdpSize = 1232

type iterativeExchangeStats struct {
	Sent           bool
	Timeout        bool
	TxPayloadBytes uint64
	RxPayloadBytes uint64
	RTT            time.Duration
}

type iterativePacketExchange interface {
	Exchange(ctx context.Context, server iterativeNameServer, qname string, qtype uint16, timeout time.Duration) (*dns.Msg, iterativeExchangeStats, error)
}

type iterativePacketExchangeWithSent interface {
	ExchangeWithSent(ctx context.Context, server iterativeNameServer, qname string, qtype uint16, timeout time.Duration, onSent func(iterativeExchangeStats)) (*dns.Msg, iterativeExchangeStats, error)
}

type iterativeXDPResponseKey struct {
	serverIP [4]byte
	dstPort  uint16
	dnsID    uint16
}

type iterativeXDPResponse struct {
	payload         []byte
	index           int
	reusablePayload bool
}

type iterativeXDPResponseTarget struct {
	ch    chan iterativeXDPResponse
	index int
}

type iterativeXDPStartedExchange struct {
	key    iterativeXDPResponseKey
	ch     chan iterativeXDPResponse
	server iterativeNameServer
	dnsID  uint16
	stats  iterativeExchangeStats
	start  time.Time
	index  int
}

type iterativeXDPResponseRouter struct {
	shards []iterativeXDPResponseRouterShard
}

type iterativeXDPResponseRouterShard struct {
	mu      sync.Mutex
	waiters map[iterativeXDPResponseKey]iterativeXDPResponseTarget
}

var activeIterativeXDPResponseRouter atomic.Pointer[iterativeXDPResponseRouter]

func newIterativeXDPResponseRouter() *iterativeXDPResponseRouter {
	const shardCount = 256
	router := &iterativeXDPResponseRouter{
		shards: make([]iterativeXDPResponseRouterShard, shardCount),
	}
	for i := range router.shards {
		router.shards[i].waiters = make(map[iterativeXDPResponseKey]iterativeXDPResponseTarget, 256)
	}
	return router
}

func setIterativeXDPResponseRouter(router *iterativeXDPResponseRouter) {
	activeIterativeXDPResponseRouter.Store(router)
}

func clearIterativeXDPResponseRouter() {
	activeIterativeXDPResponseRouter.Store(nil)
}

func iterativeXDPResponseRouterActive() bool {
	return activeIterativeXDPResponseRouter.Load() != nil
}

func dispatchIterativeXDPResponse(serverIP [4]byte, dstPort uint16, dnsID uint16, payload []byte) bool {
	router := activeIterativeXDPResponseRouter.Load()
	if router == nil {
		return false
	}
	return router.dispatch(iterativeXDPResponseKey{
		serverIP: serverIP,
		dstPort:  dstPort,
		dnsID:    dnsID,
	}, payload)
}

func (r *iterativeXDPResponseRouter) register(key iterativeXDPResponseKey) (chan iterativeXDPResponse, bool) {
	ch := make(chan iterativeXDPResponse, 1)
	if !r.registerTarget(key, ch, 0) {
		return nil, false
	}
	return ch, true
}

func (r *iterativeXDPResponseRouter) registerTarget(key iterativeXDPResponseKey, ch chan iterativeXDPResponse, index int) bool {
	shard := r.shard(key)
	shard.mu.Lock()
	defer shard.mu.Unlock()
	if _, exists := shard.waiters[key]; exists {
		return false
	}
	shard.waiters[key] = iterativeXDPResponseTarget{ch: ch, index: index}
	return true
}

func (r *iterativeXDPResponseRouter) unregister(key iterativeXDPResponseKey, ch chan iterativeXDPResponse) {
	shard := r.shard(key)
	shard.mu.Lock()
	if current, exists := shard.waiters[key]; exists && current.ch == ch {
		delete(shard.waiters, key)
	}
	shard.mu.Unlock()
}

func (r *iterativeXDPResponseRouter) dispatch(key iterativeXDPResponseKey, payload []byte) bool {
	shard := r.shard(key)
	shard.mu.Lock()
	target, exists := shard.waiters[key]
	if exists {
		delete(shard.waiters, key)
	}
	shard.mu.Unlock()
	if !exists {
		return false
	}
	payloadCopy := acquirePacketByteBuffer(len(payload))
	copy(payloadCopy, payload)
	target.ch <- iterativeXDPResponse{
		payload:         payloadCopy,
		index:           target.index,
		reusablePayload: true,
	}
	return true
}

func releaseIterativeXDPResponse(response iterativeXDPResponse) {
	if response.reusablePayload {
		releasePacketByteBuffer(response.payload)
	}
}

func (r *iterativeXDPResponseRouter) shard(key iterativeXDPResponseKey) *iterativeXDPResponseRouterShard {
	hash := uint32(2166136261)
	for _, b := range key.serverIP {
		hash ^= uint32(b)
		hash *= 16777619
	}
	hash ^= uint32(key.dstPort)
	hash *= 16777619
	hash ^= uint32(key.dnsID)
	hash *= 16777619
	return &r.shards[hash%uint32(len(r.shards))]
}

type iterativeXDPTransport struct {
	packetTemplate []byte
	packetQueue    chan<- PacketInfo
	router         *iterativeXDPResponseRouter
	token          atomic.Uint64
}

func newIterativeXDPTransport(packetTemplate []byte, packetQueue chan<- PacketInfo, router *iterativeXDPResponseRouter) *iterativeXDPTransport {
	transport := &iterativeXDPTransport{
		packetTemplate: packetTemplate,
		packetQueue:    packetQueue,
		router:         router,
	}
	transport.token.Store(uint64(time.Now().UnixNano()))
	return transport
}

func runIterativeXDPScan(xsk *xdp.Socket, source domainSource, config *Config, shutdownChan <-chan struct{}, totalDomains int) error {
	startedAt := time.Now()
	resetIterativeXDPCounters()

	link, err := netlink.LinkByName(config.NIC)
	if err != nil {
		return fmt.Errorf("getting link %s: %w", config.NIC, err)
	}
	srcMAC, dstMAC, err := ResolveMACAddresses(config, link)
	if err != nil {
		return fmt.Errorf("resolving MAC addresses: %w", err)
	}
	srcIP := net.ParseIP(config.SrcIP)
	if srcIP == nil {
		return fmt.Errorf("parsing source IP %s", config.SrcIP)
	}
	packetTemplate, err := createPacketTemplate(srcIP, srcMAC, dstMAC, config)
	if err != nil {
		return fmt.Errorf("creating packet template: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		select {
		case <-shutdownChan:
			cancel()
		case <-ctx.Done():
		}
	}()

	packetQueue := make(chan PacketInfo, boundedPacketQueueCapacity(config.MaxBatchSize))
	router := newIterativeXDPResponseRouter()
	setIterativeXDPResponseRouter(router)
	defer clearIterativeXDPResponseRouter()

	var senderWg sync.WaitGroup
	senderWg.Add(1)
	go packetSender(ctx, xsk, packetQueue, &senderWg, config)

	resolver := newIterativeResolver(config)
	resolver.backgroundCtx = ctx
	resolver.packetExchange = newIterativeXDPTransport(packetTemplate, packetQueue, router)
	writeChan, closeWriter := runAsyncIterativeResultWriter(config)
	resolveTimeout := iterativeDomainTimeout(config)

	jobs := make(chan string, maxInt(config.IterativeWorkers*4, 1024))
	var seen sync.Map
	var failed uint64
	var workers sync.WaitGroup
	for i := 0; i < config.IterativeWorkers; i++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for domain := range jobs {
				fqdn := normalizeIterativeName(domain)
				if fqdn == "." {
					continue
				}
				if _, exists := seen.LoadOrStore(fqdn, struct{}{}); exists {
					continue
				}
				atomic.AddUint64(&totalUniqueDomains, 1)
				resolveCtx, cancelResolve := context.WithTimeout(ctx, resolveTimeout)
				msg, err := resolver.Resolve(resolveCtx, fqdn, dns.TypeA)
				cancelResolve()
				if err != nil {
					atomic.AddUint64(&failed, 1)
					atomic.AddUint64(&totalDomainsProcessed, 1)
					continue
				}
				result := iterativeWriterResult{
					Name:  iterativeOutputName(fqdn, msg),
					Rcode: msg.Rcode,
				}
				if config.OutputMode != "names" {
					payload, err := msg.Pack()
					if err != nil {
						atomic.AddUint64(&failed, 1)
						atomic.AddUint64(&totalDomainsProcessed, 1)
						continue
					}
					result.Payload = payload
				}
				if sendIterativeResultToWriter(ctx, writeChan, result) {
					atomic.AddUint64(&respondedDomainsCount, 1)
				} else {
					atomic.AddUint64(&failed, 1)
				}
				atomic.AddUint64(&totalDomainsProcessed, 1)
			}
		}()
	}

	progressDone := make(chan struct{})
	if !config.Quiet {
		go iterativeProgressLogger(ctx, progressDone, config, resolver, startedAt, totalDomains)
	}

	feedErr := feedIterativeJobs(ctx, source, jobs)
	close(jobs)
	workers.Wait()
	close(progressDone)
	cancel()
	senderWg.Wait()

	savedCount, skippedCount, writeErrors := closeWriter()
	if feedErr != nil && ctx.Err() == nil {
		return feedErr
	}

	report := buildIterativeRunReport(config, resolver, startedAt, totalDomains, savedCount, skippedCount, writeErrors, atomic.LoadUint64(&failed))
	if config.MetricsFile != "" {
		if err := writeIterativeMetricsFile(config.MetricsFile, report); err != nil {
			return err
		}
	}
	renderIterativeSummary(config, report)
	return nil
}

func resetIterativeXDPCounters() {
	atomic.StoreUint64(&totalDomainsProcessed, 0)
	atomic.StoreUint64(&totalUniqueDomains, 0)
	atomic.StoreUint64(&respondedDomainsCount, 0)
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
	packetQueueHighWater.Store(0)
	senderBatchLastReason.Store("")
	for i := range txBatchHistogram {
		atomic.StoreUint64(&txBatchHistogram[i], 0)
	}
}

func (t *iterativeXDPTransport) Exchange(ctx context.Context, server iterativeNameServer, qname string, qtype uint16, timeout time.Duration) (*dns.Msg, iterativeExchangeStats, error) {
	return t.ExchangeWithSent(ctx, server, qname, qtype, timeout, nil)
}

func (t *iterativeXDPTransport) ExchangeWithSent(ctx context.Context, server iterativeNameServer, qname string, qtype uint16, timeout time.Duration, onSent func(iterativeExchangeStats)) (*dns.Msg, iterativeExchangeStats, error) {
	if done := startIterativeTiming("Iterative_XDP_RoundTrip"); done != nil {
		defer done()
	}
	var stats iterativeExchangeStats
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	timeoutCh := timer.C

	serverIP, ok := iterativeServerIPv4(server)
	if !ok {
		return nil, stats, fmt.Errorf("iterative AF_XDP server must be IPv4: %s", server.IP)
	}

	qname = normalizeIterativeName(qname)
	key, ch, dnsID, srcPort, ipID, err := t.registerWaiter(serverIP)
	if err != nil {
		return nil, stats, err
	}
	defer func() {
		t.router.unregister(key, ch)
		select {
		case response := <-ch:
			releaseIterativeXDPResponse(response)
		default:
		}
	}()

	var encodeStart time.Time
	if performanceEnabled.Load() {
		encodeStart = time.Now()
	}
	dnsPayload, err := buildDNSQueryPayload(qname, qtype, dnsID, false, iterativeXDPUdpSize)
	if err != nil {
		return nil, stats, err
	}
	packet := preparePacketWithDNSPayload(t.packetTemplate, dnsPayload, serverIP, srcPort, ipID)
	if performanceEnabled.Load() {
		recordTiming("Iterative_XDP_BuildPacket", time.Since(encodeStart))
	}
	stats.TxPayloadBytes = uint64(len(dnsPayload))

	start := time.Now()
	select {
	case <-ctx.Done():
		return nil, stats, ctx.Err()
	case <-timeoutCh:
		stats.Timeout = true
		return nil, stats, fmt.Errorf("iterative AF_XDP send timeout to %s for %s/%d", server.IP, qname, qtype)
	default:
	}
	var queueStart time.Time
	if performanceEnabled.Load() {
		queueStart = time.Now()
	}
	select {
	case t.packetQueue <- PacketInfo{Domain: qname, PacketBytes: packet, Attempt: 1, ResolverIndex: -1}:
		if performanceEnabled.Load() {
			recordTiming("Iterative_XDP_QueueSend", time.Since(queueStart))
		}
		stats.Sent = true
		atomic.AddUint64(&initialPacketsQueued, 1)
		observePacketQueueLen(len(t.packetQueue))
		if onSent != nil {
			onSent(stats)
		}
	case <-ctx.Done():
		if performanceEnabled.Load() {
			recordTiming("Iterative_XDP_QueueSend", time.Since(queueStart))
		}
		return nil, stats, ctx.Err()
	case <-timeoutCh:
		if performanceEnabled.Load() {
			recordTiming("Iterative_XDP_QueueSend", time.Since(queueStart))
		}
		stats.Timeout = true
		return nil, stats, fmt.Errorf("iterative AF_XDP send timeout to %s for %s/%d", server.IP, qname, qtype)
	}

	select {
	case response := <-ch:
		stats.RTT = time.Since(start)
		stats.RxPayloadBytes = uint64(len(response.payload))
		msg := new(dns.Msg)
		err := msg.Unpack(response.payload)
		releaseIterativeXDPResponse(response)
		if err != nil {
			return nil, stats, err
		}
		if msg.Id != dnsID {
			return nil, stats, fmt.Errorf("mismatched DNS ID from %s", server.IP)
		}
		return msg, stats, nil
	case <-ctx.Done():
		return nil, stats, ctx.Err()
	case <-timeoutCh:
		stats.Timeout = true
		return nil, stats, fmt.Errorf("iterative AF_XDP timeout from %s for %s/%d", server.IP, qname, qtype)
	}
}

func (t *iterativeXDPTransport) StartExchange(ctx context.Context, server iterativeNameServer, qname string, qtype uint16, timeoutCh <-chan time.Time, responseCh chan iterativeXDPResponse, index int) (iterativeXDPStartedExchange, iterativeExchangeStats, error) {
	qname = normalizeIterativeName(qname)
	var stats iterativeExchangeStats
	dnsPayload, err := buildDNSQueryPayload(qname, qtype, 0, false, iterativeXDPUdpSize)
	if err != nil {
		return iterativeXDPStartedExchange{}, stats, err
	}
	return t.StartExchangePrepared(ctx, server, qname, qtype, dnsPayload, timeoutCh, responseCh, index)
}

func (t *iterativeXDPTransport) StartExchangePrepared(ctx context.Context, server iterativeNameServer, qname string, qtype uint16, dnsPayload []byte, timeoutCh <-chan time.Time, responseCh chan iterativeXDPResponse, index int) (iterativeXDPStartedExchange, iterativeExchangeStats, error) {
	var stats iterativeExchangeStats

	serverIP, ok := iterativeServerIPv4(server)
	if !ok {
		return iterativeXDPStartedExchange{}, stats, fmt.Errorf("iterative AF_XDP server must be IPv4: %s", server.IP)
	}

	qname = normalizeIterativeName(qname)
	key, dnsID, srcPort, ipID, err := t.registerWaiterTo(serverIP, responseCh, index)
	if err != nil {
		return iterativeXDPStartedExchange{}, stats, err
	}
	registered := true
	defer func() {
		if registered {
			t.router.unregister(key, responseCh)
		}
	}()

	var encodeStart time.Time
	if performanceEnabled.Load() {
		encodeStart = time.Now()
	}
	packet := prepareReusablePacketWithDNSPayloadID(t.packetTemplate, dnsPayload, serverIP, srcPort, ipID, dnsID, true)
	if performanceEnabled.Load() {
		recordTiming("Iterative_XDP_BuildPacket", time.Since(encodeStart))
	}
	stats.TxPayloadBytes = uint64(len(dnsPayload))

	var queueStart time.Time
	if performanceEnabled.Load() {
		queueStart = time.Now()
	}
	start := time.Now()
	select {
	case t.packetQueue <- PacketInfo{Domain: qname, PacketBytes: packet, Attempt: 1, ResolverIndex: -1, ReusablePacket: true}:
		if performanceEnabled.Load() {
			recordTiming("Iterative_XDP_QueueSend", time.Since(queueStart))
		}
		stats.Sent = true
		atomic.AddUint64(&initialPacketsQueued, 1)
		observePacketQueueLen(len(t.packetQueue))
	case <-ctx.Done():
		if performanceEnabled.Load() {
			recordTiming("Iterative_XDP_QueueSend", time.Since(queueStart))
		}
		releasePacketByteBuffer(packet)
		return iterativeXDPStartedExchange{}, stats, ctx.Err()
	case <-timeoutCh:
		if performanceEnabled.Load() {
			recordTiming("Iterative_XDP_QueueSend", time.Since(queueStart))
		}
		stats.Timeout = true
		releasePacketByteBuffer(packet)
		return iterativeXDPStartedExchange{}, stats, fmt.Errorf("iterative AF_XDP send timeout to %s for %s/%d", server.IP, qname, qtype)
	}

	registered = false
	return iterativeXDPStartedExchange{
		key:    key,
		ch:     responseCh,
		server: server,
		dnsID:  dnsID,
		stats:  stats,
		start:  start,
		index:  index,
	}, stats, nil
}

func (t *iterativeXDPTransport) unregisterStartedExchange(waiter iterativeXDPStartedExchange) {
	t.router.unregister(waiter.key, waiter.ch)
}

func (r *iterativeResolver) queryZoneCutXDP(ctx context.Context, transport *iterativeXDPTransport, cut iterativeZoneCut, qname string, qtype uint16) (*dns.Msg, error) {
	if r.hedgeDelay > 0 {
		return r.queryZoneCutXDPHedged(ctx, transport, cut, qname, qtype)
	}
	return r.queryZoneCutXDPImmediate(ctx, transport, cut, qname, qtype)
}

func (r *iterativeResolver) queryZoneCutXDPImmediate(ctx context.Context, transport *iterativeXDPTransport, cut iterativeZoneCut, qname string, qtype uint16) (*dns.Msg, error) {
	var lastResponse *dns.Msg
	var lastErr error

	var serverBuf [8]iterativeNameServer
	servers := r.orderedAuthorityServersForQueryInto(cut.Name, qname, cut.Servers, serverBuf[:0])
	if len(servers) == 0 {
		return nil, fmt.Errorf("no servers available for zone cut %s", cut.Name)
	}
	atomic.AddUint64(&r.fanoutGroups, 1)
	atomic.AddUint64(&r.fanoutServers, uint64(len(servers)))
	observeIterativeFanoutMax(&r.fanoutMax, uint64(len(servers)))

	var encodeStart time.Time
	if performanceEnabled.Load() {
		encodeStart = time.Now()
	}
	baseDNSPayload, err := buildDNSQueryPayload(qname, qtype, 0, false, iterativeXDPUdpSize)
	if err != nil {
		return nil, err
	}
	if performanceEnabled.Load() {
		recordTiming("Iterative_XDP_BuildPayload", time.Since(encodeStart))
	}

	timeout := r.timeout
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	timeoutCh := timer.C

	var waiterBuf [8]iterativeXDPStartedExchange
	waiters := waiterBuf[:0]
	if len(servers) > len(waiterBuf) {
		waiters = make([]iterativeXDPStartedExchange, 0, len(servers))
	}
	responseCh := make(chan iterativeXDPResponse, len(servers))
	defer func() {
		for _, waiter := range waiters {
			transport.unregisterStartedExchange(waiter)
		}
		for {
			select {
			case response := <-responseCh:
				releaseIterativeXDPResponse(response)
			default:
				return
			}
		}
	}()

	var barrierStart time.Time
	if performanceEnabled.Load() {
		barrierStart = time.Now()
	}
	for i, server := range servers {
		if i > 0 {
			atomic.AddUint64(&r.authorityHedges, 1)
		}
		waiter, stats, err := transport.StartExchangePrepared(ctx, server, qname, qtype, baseDNSPayload, timeoutCh, responseCh, i)
		if stats.Sent {
			atomic.AddUint64(&r.txPayloadBytes, stats.TxPayloadBytes)
			atomic.AddUint64(&r.queries, 1)
			r.recordCutQuery(cut.Name)
		}
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				return nil, err
			}
			atomic.AddUint64(&r.queryErrors, 1)
			if stats.Timeout || isDNSTimeout(err) {
				atomic.AddUint64(&r.timeouts, 1)
				r.recordServerTimeout(cut.Name, server.IP)
			} else {
				r.recordServerFailure(cut.Name, server.IP)
			}
			lastErr = err
			if stats.Timeout {
				break
			}
			continue
		}
		waiters = append(waiters, waiter)
	}
	if performanceEnabled.Load() {
		recordTiming("Iterative_QueryZoneCut_SendBarrier", time.Since(barrierStart))
	}

	if len(waiters) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("no servers available for zone cut %s", cut.Name)
	}

	completed := 0
	var doneBuf [8]bool
	var doneWaiter []bool
	if len(waiters) > len(doneBuf) {
		doneWaiter = make([]bool, len(waiters))
	} else {
		doneWaiter = doneBuf[:len(waiters)]
	}
	var resultWaitStart time.Time
	if performanceEnabled.Load() {
		resultWaitStart = time.Now()
	}
	for completed < len(waiters) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timeoutCh:
			for i := range waiters {
				if doneWaiter[i] {
					continue
				}
				atomic.AddUint64(&r.queryErrors, 1)
				atomic.AddUint64(&r.timeouts, 1)
				r.recordServerTimeout(cut.Name, waiters[i].server.IP)
			}
			if performanceEnabled.Load() {
				recordTiming("Iterative_QueryZoneCut_ResultWait", time.Since(resultWaitStart))
			}
			if lastResponse != nil {
				return lastResponse, nil
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("iterative AF_XDP timeout for zone cut %s", cut.Name)
		case response := <-responseCh:
			waiterIndex := response.index
			if waiterIndex < 0 || waiterIndex >= len(waiters) {
				releaseIterativeXDPResponse(response)
				continue
			}
			if doneWaiter[waiterIndex] {
				releaseIterativeXDPResponse(response)
				continue
			}
			doneWaiter[waiterIndex] = true
			completed++
			waiter := waiters[waiterIndex]
			stats := waiter.stats
			stats.RTT = time.Since(waiter.start)
			stats.RxPayloadBytes = uint64(len(response.payload))
			msg := new(dns.Msg)
			err := msg.Unpack(response.payload)
			releaseIterativeXDPResponse(response)
			if err != nil {
				atomic.AddUint64(&r.queryErrors, 1)
				r.recordServerFailure(cut.Name, waiter.server.IP)
				lastErr = err
				continue
			}
			if msg.Id != waiter.dnsID {
				atomic.AddUint64(&r.queryErrors, 1)
				r.recordServerFailure(cut.Name, waiter.server.IP)
				lastErr = fmt.Errorf("mismatched DNS ID from %s", waiter.server.IP)
				continue
			}

			atomic.AddUint64(&r.rxPayloadBytes, stats.RxPayloadBytes)
			atomic.AddUint64(&r.responses, 1)
			r.recordServerSuccess(cut.Name, waiter.server.IP, stats.RTT)
			if msg.Truncated {
				atomic.AddUint64(&r.truncated, 1)
			}
			if msg.Rcode == dns.RcodeServerFailure || msg.Rcode == dns.RcodeRefused {
				if msg.Rcode == dns.RcodeServerFailure {
					atomic.AddUint64(&r.servfail, 1)
				} else {
					atomic.AddUint64(&r.refused, 1)
				}
				r.recordServerFailure(cut.Name, waiter.server.IP)
				lastResponse = msg
				continue
			}
			if waiter.index > 0 {
				atomic.AddUint64(&r.authorityWins, 1)
			}
			if performanceEnabled.Load() {
				recordTiming("Iterative_QueryZoneCut_ResultWait", time.Since(resultWaitStart))
			}
			return msg, nil
		}
	}
	if performanceEnabled.Load() {
		recordTiming("Iterative_QueryZoneCut_ResultWait", time.Since(resultWaitStart))
	}

	if lastResponse != nil {
		return lastResponse, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no servers available for zone cut %s", cut.Name)
}

func (r *iterativeResolver) queryZoneCutXDPHedged(ctx context.Context, transport *iterativeXDPTransport, cut iterativeZoneCut, qname string, qtype uint16) (*dns.Msg, error) {
	var lastResponse *dns.Msg
	var lastErr error

	var serverBuf [8]iterativeNameServer
	servers := r.orderedAuthorityServersForQueryInto(cut.Name, qname, cut.Servers, serverBuf[:0])
	if len(servers) == 0 {
		return nil, fmt.Errorf("no servers available for zone cut %s", cut.Name)
	}
	atomic.AddUint64(&r.fanoutGroups, 1)

	var encodeStart time.Time
	if performanceEnabled.Load() {
		encodeStart = time.Now()
	}
	baseDNSPayload, err := buildDNSQueryPayload(qname, qtype, 0, false, iterativeXDPUdpSize)
	if err != nil {
		return nil, err
	}
	if performanceEnabled.Load() {
		recordTiming("Iterative_XDP_BuildPayload", time.Since(encodeStart))
	}

	timeout := r.timeout
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	timeoutCh := timer.C

	var waiterBuf [8]iterativeXDPStartedExchange
	waiters := waiterBuf[:0]
	if len(servers) > len(waiterBuf) {
		waiters = make([]iterativeXDPStartedExchange, 0, len(servers))
	}
	var waiterByIndexBuf [8]iterativeXDPStartedExchange
	var waiterByIndex []iterativeXDPStartedExchange
	if len(servers) > len(waiterByIndexBuf) {
		waiterByIndex = make([]iterativeXDPStartedExchange, len(servers))
	} else {
		waiterByIndex = waiterByIndexBuf[:len(servers)]
	}
	var waiterStartedBuf [8]bool
	var waiterStarted []bool
	if len(servers) > len(waiterStartedBuf) {
		waiterStarted = make([]bool, len(servers))
	} else {
		waiterStarted = waiterStartedBuf[:len(servers)]
	}
	responseCh := make(chan iterativeXDPResponse, len(servers))
	defer func() {
		for _, waiter := range waiters {
			transport.unregisterStartedExchange(waiter)
		}
		for {
			select {
			case response := <-responseCh:
				releaseIterativeXDPResponse(response)
			default:
				return
			}
		}
	}()

	var barrierStart time.Time
	if performanceEnabled.Load() {
		barrierStart = time.Now()
	}
	nextServer := 0
	launchServer := func() bool {
		if nextServer >= len(servers) {
			return false
		}
		index := nextServer
		server := servers[index]
		nextServer++
		if index > 0 {
			atomic.AddUint64(&r.authorityHedges, 1)
		}
		waiter, stats, err := transport.StartExchangePrepared(ctx, server, qname, qtype, baseDNSPayload, timeoutCh, responseCh, index)
		if stats.Sent {
			atomic.AddUint64(&r.txPayloadBytes, stats.TxPayloadBytes)
			atomic.AddUint64(&r.queries, 1)
			r.recordCutQuery(cut.Name)
		}
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				lastErr = err
				nextServer = len(servers)
				return false
			}
			atomic.AddUint64(&r.queryErrors, 1)
			if stats.Timeout || isDNSTimeout(err) {
				atomic.AddUint64(&r.timeouts, 1)
				r.recordServerTimeout(cut.Name, server.IP)
			} else {
				r.recordServerFailure(cut.Name, server.IP)
			}
			lastErr = err
			if stats.Timeout {
				nextServer = len(servers)
				return false
			}
			return nextServer < len(servers)
		}
		waiters = append(waiters, waiter)
		waiterByIndex[index] = waiter
		waiterStarted[index] = true
		atomic.AddUint64(&r.fanoutServers, 1)
		observeIterativeFanoutMax(&r.fanoutMax, uint64(len(waiters)))
		return nextServer < len(servers)
	}

	if r.hedgeDelay <= 0 {
		for launchServer() {
		}
	} else {
		for len(waiters) == 0 && launchServer() {
		}
	}
	if performanceEnabled.Load() {
		recordTiming("Iterative_QueryZoneCut_SendBarrier", time.Since(barrierStart))
	}

	if len(waiters) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, fmt.Errorf("no servers available for zone cut %s", cut.Name)
	}

	completed := 0
	var doneBuf [8]bool
	var doneWaiter []bool
	if len(servers) > len(doneBuf) {
		doneWaiter = make([]bool, len(servers))
	} else {
		doneWaiter = doneBuf[:len(servers)]
	}
	var hedgeTimer *time.Timer
	var hedgeCh <-chan time.Time
	if r.hedgeDelay > 0 && nextServer < len(servers) {
		hedgeTimer = time.NewTimer(r.hedgeDelay)
		hedgeCh = hedgeTimer.C
		defer hedgeTimer.Stop()
	}
	resetHedgeTimer := func() {
		if hedgeTimer == nil {
			return
		}
		if nextServer >= len(servers) {
			hedgeCh = nil
			if !hedgeTimer.Stop() {
				select {
				case <-hedgeTimer.C:
				default:
				}
			}
			return
		}
		if !hedgeTimer.Stop() {
			select {
			case <-hedgeTimer.C:
			default:
			}
		}
		hedgeTimer.Reset(r.hedgeDelay)
		hedgeCh = hedgeTimer.C
	}
	launchNextImmediately := func() {
		if r.hedgeDelay <= 0 || nextServer >= len(servers) {
			return
		}
		launchServer()
		resetHedgeTimer()
	}
	var resultWaitStart time.Time
	if performanceEnabled.Load() {
		resultWaitStart = time.Now()
	}
	for completed < len(waiters) || nextServer < len(servers) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timeoutCh:
			for i := range waiters {
				if doneWaiter[waiters[i].index] {
					continue
				}
				atomic.AddUint64(&r.queryErrors, 1)
				atomic.AddUint64(&r.timeouts, 1)
				r.recordServerTimeout(cut.Name, waiters[i].server.IP)
			}
			if performanceEnabled.Load() {
				recordTiming("Iterative_QueryZoneCut_ResultWait", time.Since(resultWaitStart))
			}
			if lastResponse != nil {
				return lastResponse, nil
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("iterative AF_XDP timeout for zone cut %s", cut.Name)
		case <-hedgeCh:
			launchServer()
			resetHedgeTimer()
		case response := <-responseCh:
			waiterIndex := response.index
			if waiterIndex < 0 || waiterIndex >= len(waiterByIndex) || !waiterStarted[waiterIndex] {
				releaseIterativeXDPResponse(response)
				continue
			}
			if doneWaiter[waiterIndex] {
				releaseIterativeXDPResponse(response)
				continue
			}
			doneWaiter[waiterIndex] = true
			completed++
			waiter := waiterByIndex[waiterIndex]
			stats := waiter.stats
			stats.RTT = time.Since(waiter.start)
			stats.RxPayloadBytes = uint64(len(response.payload))
			msg := new(dns.Msg)
			err := msg.Unpack(response.payload)
			releaseIterativeXDPResponse(response)
			if err != nil {
				atomic.AddUint64(&r.queryErrors, 1)
				r.recordServerFailure(cut.Name, waiter.server.IP)
				lastErr = err
				launchNextImmediately()
				continue
			}
			if msg.Id != waiter.dnsID {
				atomic.AddUint64(&r.queryErrors, 1)
				r.recordServerFailure(cut.Name, waiter.server.IP)
				lastErr = fmt.Errorf("mismatched DNS ID from %s", waiter.server.IP)
				launchNextImmediately()
				continue
			}

			atomic.AddUint64(&r.rxPayloadBytes, stats.RxPayloadBytes)
			atomic.AddUint64(&r.responses, 1)
			r.recordServerSuccess(cut.Name, waiter.server.IP, stats.RTT)
			if msg.Truncated {
				atomic.AddUint64(&r.truncated, 1)
			}
			if msg.Rcode == dns.RcodeServerFailure || msg.Rcode == dns.RcodeRefused {
				if msg.Rcode == dns.RcodeServerFailure {
					atomic.AddUint64(&r.servfail, 1)
				} else {
					atomic.AddUint64(&r.refused, 1)
				}
				r.recordServerFailure(cut.Name, waiter.server.IP)
				lastResponse = msg
				launchNextImmediately()
				continue
			}
			if waiter.index > 0 {
				atomic.AddUint64(&r.authorityWins, 1)
			}
			if performanceEnabled.Load() {
				recordTiming("Iterative_QueryZoneCut_ResultWait", time.Since(resultWaitStart))
			}
			return msg, nil
		}
	}
	if performanceEnabled.Load() {
		recordTiming("Iterative_QueryZoneCut_ResultWait", time.Since(resultWaitStart))
	}

	if lastResponse != nil {
		return lastResponse, nil
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, fmt.Errorf("no servers available for zone cut %s", cut.Name)
}

func (t *iterativeXDPTransport) registerWaiter(serverIP [4]byte) (iterativeXDPResponseKey, chan iterativeXDPResponse, uint16, uint16, uint16, error) {
	for attempts := 0; attempts < 16; attempts++ {
		dnsID, srcPort, ipID := t.nextToken()
		key := iterativeXDPResponseKey{
			serverIP: serverIP,
			dstPort:  srcPort,
			dnsID:    dnsID,
		}
		ch, ok := t.router.register(key)
		if ok {
			return key, ch, dnsID, srcPort, ipID, nil
		}
	}
	return iterativeXDPResponseKey{}, nil, 0, 0, 0, fmt.Errorf("could not allocate iterative AF_XDP query token")
}

func (t *iterativeXDPTransport) registerWaiterTo(serverIP [4]byte, ch chan iterativeXDPResponse, index int) (iterativeXDPResponseKey, uint16, uint16, uint16, error) {
	for attempts := 0; attempts < 16; attempts++ {
		dnsID, srcPort, ipID := t.nextToken()
		key := iterativeXDPResponseKey{
			serverIP: serverIP,
			dstPort:  srcPort,
			dnsID:    dnsID,
		}
		if t.router.registerTarget(key, ch, index) {
			return key, dnsID, srcPort, ipID, nil
		}
	}
	return iterativeXDPResponseKey{}, 0, 0, 0, fmt.Errorf("could not allocate iterative AF_XDP query token")
}

func (t *iterativeXDPTransport) nextToken() (uint16, uint16, uint16) {
	value := t.token.Add(0x9e3779b97f4a7c15)
	dnsID := uint16(value >> 48)
	srcPort := uint16(1024 + ((value >> 16) % (65536 - 1024)))
	ipID := uint16(value)
	return dnsID, srcPort, ipID
}

func iterativeServerIPv4(server iterativeNameServer) ([4]byte, bool) {
	if server.IP4 != ([4]byte{}) {
		return server.IP4, true
	}
	ip := net.ParseIP(server.IP).To4()
	if ip == nil {
		return [4]byte{}, false
	}
	var out [4]byte
	copy(out[:], ip)
	return out, true
}

func queryPacketDNSID(packet []byte) uint16 {
	if len(packet) < 44 {
		return 0
	}
	return binary.BigEndian.Uint16(packet[42:44])
}
