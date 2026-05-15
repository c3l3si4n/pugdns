package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"
)

const (
	iterativeDefaultTTL                 = 10 * time.Minute
	iterativeMaxCNAME                   = 16
	iterativeMaxResolvedReferralServers = 0
	iterativeCNAMEStop                  = "stop"
	iterativeCNAMEChase                 = "chase"
)

var errIterativeCoalesceMiss = errors.New("iterative coalesced lookup did not produce a shareable delegation")

var rootHintsIPv4 = []iterativeNameServer{
	{Name: "a.root-servers.net.", IP: "198.41.0.4"},
	{Name: "b.root-servers.net.", IP: "170.247.170.2"},
	{Name: "c.root-servers.net.", IP: "192.33.4.12"},
	{Name: "d.root-servers.net.", IP: "199.7.91.13"},
	{Name: "e.root-servers.net.", IP: "192.203.230.10"},
	{Name: "f.root-servers.net.", IP: "192.5.5.241"},
	{Name: "g.root-servers.net.", IP: "192.112.36.4"},
	{Name: "h.root-servers.net.", IP: "198.97.190.53"},
	{Name: "i.root-servers.net.", IP: "192.36.148.17"},
	{Name: "j.root-servers.net.", IP: "192.58.128.30"},
	{Name: "k.root-servers.net.", IP: "193.0.14.129"},
	{Name: "l.root-servers.net.", IP: "199.7.83.42"},
	{Name: "m.root-servers.net.", IP: "202.12.27.33"},
}

type iterativeNameServer struct {
	Name string  `json:"name"`
	IP   string  `json:"ip"`
	IP4  [4]byte `json:"-"`
}

type iterativeZoneCut struct {
	Name    string                `json:"name"`
	Servers []iterativeNameServer `json:"servers"`
	Expires time.Time             `json:"expires"`
}

type iterativeAddressSet struct {
	Addrs   []string
	Expires time.Time
}

type iterativeRTTState struct {
	SRTT                time.Duration `json:"srtt"`
	Variance            time.Duration `json:"variance"`
	ConsecutiveTimeouts uint32        `json:"consecutive_timeouts"`
	DeadUntil           time.Time     `json:"dead_until"`
	Successes           uint64        `json:"successes"`
	Failures            uint64        `json:"failures"`
}

type iterativeRTTStore struct {
	shards []iterativeRTTShard
}

type iterativeRTTShard struct {
	mu     sync.RWMutex
	states map[string]*iterativeRTTState
}

type iterativeResolver struct {
	timeout                  time.Duration
	maxDepth                 int
	qnameMinimize            bool
	cnameMode                string
	packetExchange           iterativePacketExchange
	backgroundCtx            context.Context
	authorityFanout          int
	hedgeDelay               time.Duration
	zoneRTT                  bool
	referralImmediateServers int

	cacheMu   sync.RWMutex
	cutCache  map[string]iterativeZoneCut
	addrCache map[string]iterativeAddressSet
	rtt       *iterativeRTTStore
	zoneRtt   *iterativeRTTStore
	cutGroup  singleflight.Group
	addrGroup singleflight.Group

	queries         uint64
	responses       uint64
	queryErrors     uint64
	timeouts        uint64
	rootQueries     uint64
	tldQueries      uint64
	authQueries     uint64
	referrals       uint64
	glueHits        uint64
	glueMisses      uint64
	cutCacheHits    uint64
	cutCacheMisses  uint64
	addrCacheHits   uint64
	addrCacheMisses uint64
	tcpFallbacks    uint64
	truncated       uint64
	cnameChases     uint64
	cnameStops      uint64
	nxdomain        uint64
	nodata          uint64
	servfail        uint64
	refused         uint64
	depthExceeded   uint64
	txPayloadBytes  uint64
	rxPayloadBytes  uint64
	cutCoalesced    uint64
	addrCoalesced   uint64
	authorityHedges uint64
	authorityWins   uint64
	fanoutGroups    uint64
	fanoutServers   uint64
	fanoutMax       uint64

	addrEarlyReturns         uint64
	addrImmediateServers     uint64
	addrBackgroundBatches    uint64
	addrBackgroundServers    uint64
	addrBackgroundCutUpdates uint64
}

type iterativeResolverSnapshot struct {
	Queries                  uint64  `json:"queries"`
	Responses                uint64  `json:"responses"`
	QueryErrors              uint64  `json:"query_errors"`
	Timeouts                 uint64  `json:"timeouts"`
	RootQueries              uint64  `json:"root_queries"`
	TLDQueries               uint64  `json:"tld_queries"`
	AuthQueries              uint64  `json:"auth_queries"`
	Referrals                uint64  `json:"referrals"`
	GlueHits                 uint64  `json:"glue_hits"`
	GlueMisses               uint64  `json:"glue_misses"`
	CutCacheHits             uint64  `json:"cut_cache_hits"`
	CutCacheMisses           uint64  `json:"cut_cache_misses"`
	AddrCacheHits            uint64  `json:"addr_cache_hits"`
	AddrCacheMisses          uint64  `json:"addr_cache_misses"`
	TCPFallbacks             uint64  `json:"tcp_fallbacks"`
	Truncated                uint64  `json:"truncated"`
	CNAMEChases              uint64  `json:"cname_chases"`
	CNAMEStops               uint64  `json:"cname_stops"`
	NXDOMAIN                 uint64  `json:"nxdomain"`
	NODATA                   uint64  `json:"nodata"`
	SERVFAIL                 uint64  `json:"servfail"`
	REFUSED                  uint64  `json:"refused"`
	DepthExceeded            uint64  `json:"depth_exceeded"`
	TxPayloadBytes           uint64  `json:"tx_payload_bytes"`
	RxPayloadBytes           uint64  `json:"rx_payload_bytes"`
	CutCoalesced             uint64  `json:"cut_coalesced"`
	AddrCoalesced            uint64  `json:"addr_coalesced"`
	AuthorityHedges          uint64  `json:"authority_hedges"`
	AuthorityWins            uint64  `json:"authority_hedge_wins"`
	FanoutGroups             uint64  `json:"fanout_groups"`
	FanoutServers            uint64  `json:"fanout_servers"`
	FanoutMax                uint64  `json:"fanout_max"`
	FanoutAverage            float64 `json:"fanout_average"`
	AddrEarlyReturns         uint64  `json:"addr_early_returns"`
	AddrImmediateServers     uint64  `json:"addr_immediate_servers"`
	AddrImmediateAverage     float64 `json:"addr_immediate_average"`
	AddrBackgroundBatches    uint64  `json:"addr_background_batches"`
	AddrBackgroundServers    uint64  `json:"addr_background_servers"`
	AddrBackgroundCutUpdates uint64  `json:"addr_background_cut_updates"`
	TxMBps                   float64 `json:"tx_mbps"`
	RxMBps                   float64 `json:"rx_mbps"`
	TotalMBps                float64 `json:"total_mbps"`
	CutCacheSize             int     `json:"cut_cache_size"`
	AddrCacheSize            int     `json:"addr_cache_size"`
	TrackedServers           int     `json:"tracked_servers"`
}

type iterativeRunReport struct {
	Version    string    `json:"version"`
	BuildTime  string    `json:"build_time"`
	GitCommit  string    `json:"git_commit"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`

	DurationSeconds float64 `json:"duration_seconds"`

	Config struct {
		ResolveMode              string `json:"resolve_mode"`
		Transport                string `json:"transport"`
		CNAMEMode                string `json:"cname_mode"`
		Workers                  int    `json:"workers"`
		Timeout                  string `json:"timeout"`
		MaxDepth                 int    `json:"max_depth"`
		QnameMinimize            bool   `json:"qname_minimize"`
		AuthorityFanout          int    `json:"authority_fanout"`
		HedgeDelay               string `json:"hedge_delay"`
		ZoneRTT                  bool   `json:"zone_rtt"`
		ReferralImmediateServers int    `json:"referral_immediate_servers"`
		OutputEnabled            bool   `json:"output_enabled"`
		OutputMode               string `json:"output_mode"`
		XDPMode                  string `json:"xdp_mode"`
		XDPAttachMode            string `json:"xdp_attach_mode"`
	} `json:"config"`

	Domains struct {
		Input       int    `json:"input"`
		Unique      uint64 `json:"unique"`
		Processed   uint64 `json:"processed"`
		Successful  int64  `json:"successful"`
		Failed      uint64 `json:"failed"`
		Skipped     int64  `json:"skipped"`
		WriteErrors int64  `json:"write_errors"`
	} `json:"domains"`

	Throughput struct {
		TxMegabytesPerSecond    float64 `json:"tx_megabytes_per_second"`
		RxMegabytesPerSecond    float64 `json:"rx_megabytes_per_second"`
		TotalMegabytesPerSecond float64 `json:"total_megabytes_per_second"`
		TxGigabytesPerSecond    float64 `json:"tx_gigabytes_per_second"`
		RxGigabytesPerSecond    float64 `json:"rx_gigabytes_per_second"`
		TotalGigabytesPerSecond float64 `json:"total_gigabytes_per_second"`
		AnswersPerQuery         float64 `json:"answers_per_query"`
		QueriesPerDomain        float64 `json:"queries_per_domain"`
	} `json:"throughput"`

	Iterative iterativeResolverSnapshot `json:"iterative"`
	TxBatch   txBatchSnapshot           `json:"tx_batch"`

	AF_XDP struct {
		Enabled             bool   `json:"enabled"`
		SubmittedPackets    uint64 `json:"submitted_packets"`
		TxFrameBytes        uint64 `json:"tx_frame_bytes"`
		RxFrameBytes        uint64 `json:"rx_frame_bytes"`
		UsefulRxFrameBytes  uint64 `json:"useful_rx_frame_bytes"`
		BPFRingbufDrops     uint64 `json:"bpf_ringbuf_drops"`
		RingbufRecords      uint64 `json:"ringbuf_records"`
		RingbufBytes        uint64 `json:"ringbuf_bytes"`
		DNSPayloadBytes     uint64 `json:"dns_payload_bytes"`
		AverageRingbufBytes uint64 `json:"average_ringbuf_record_bytes"`
		MalformedRecords    uint64 `json:"malformed_records"`
		NameParseFailures   uint64 `json:"name_parse_failures"`
		DescriptorStarves   uint64 `json:"descriptor_starves"`
		PartialSubmissions  uint64 `json:"partial_submissions"`
		PacketQueueHighMark int64  `json:"packet_queue_high_water"`
	} `json:"af_xdp"`

	Operations []operationMetric `json:"operations,omitempty"`
}

type iterativeWriterResult struct {
	Name    string
	Rcode   int
	Payload []byte
}

func startIterativeTiming(name string) func() {
	if !performanceEnabled.Load() {
		return nil
	}
	start := time.Now()
	return func() {
		recordTiming(name, time.Since(start))
	}
}

func newIterativeResolver(config *Config) *iterativeResolver {
	timeout := config.IterativeTimeout
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}
	maxDepth := config.IterativeMaxDepth
	if maxDepth <= 0 {
		maxDepth = 32
	}
	cnameMode := strings.ToLower(strings.TrimSpace(config.IterativeCNAMEMode))
	if cnameMode == "" {
		cnameMode = iterativeCNAMEStop
	}
	resolver := &iterativeResolver{
		timeout:                  timeout,
		maxDepth:                 maxDepth,
		qnameMinimize:            config.IterativeQnameMinimize,
		cnameMode:                cnameMode,
		backgroundCtx:            context.Background(),
		authorityFanout:          config.IterativeAuthorityFanout,
		hedgeDelay:               config.IterativeHedgeDelay,
		zoneRTT:                  config.IterativeZoneRTT,
		referralImmediateServers: config.IterativeReferralImmediateServers,
		cutCache:                 make(map[string]iterativeZoneCut, 4096),
		addrCache:                make(map[string]iterativeAddressSet, 4096),
		rtt:                      newIterativeRTTStore(4096),
	}
	if resolver.zoneRTT {
		resolver.zoneRtt = newIterativeRTTStore(4096)
	}
	resolver.cutCache["."] = iterativeZoneCut{
		Name:    ".",
		Servers: dedupeIterativeServers(rootHintsIPv4),
		Expires: time.Time{},
	}
	return resolver
}

func newIterativeRTTStore(capacity int) *iterativeRTTStore {
	const shardCount = 256
	store := &iterativeRTTStore{
		shards: make([]iterativeRTTShard, shardCount),
	}
	shardCapacity := capacity / shardCount
	if shardCapacity < 4 {
		shardCapacity = 4
	}
	for i := range store.shards {
		store.shards[i].states = make(map[string]*iterativeRTTState, shardCapacity)
	}
	return store
}

func (s *iterativeRTTStore) score(key string, now time.Time) (float64, bool) {
	if s == nil || key == "" {
		return 10, false
	}
	shard := s.shard(key)
	shard.mu.RLock()
	state := shard.states[key]
	if state == nil {
		shard.mu.RUnlock()
		return 10, false
	}
	score := iterativeServerScore(state, now)
	shard.mu.RUnlock()
	return score, true
}

func (s *iterativeRTTStore) recordSuccess(key string, sample time.Duration) {
	if s == nil || key == "" {
		return
	}
	shard := s.shard(key)
	shard.mu.Lock()
	recordRTTSuccess(rttStateLocked(shard, key), sample)
	shard.mu.Unlock()
}

func (s *iterativeRTTStore) recordTimeout(key string, timeout time.Duration) {
	if s == nil || key == "" {
		return
	}
	shard := s.shard(key)
	shard.mu.Lock()
	recordRTTTimeout(rttStateLocked(shard, key), timeout)
	shard.mu.Unlock()
}

func (s *iterativeRTTStore) recordFailure(key string) {
	if s == nil || key == "" {
		return
	}
	shard := s.shard(key)
	shard.mu.Lock()
	atomic.AddUint64(&rttStateLocked(shard, key).Failures, 1)
	shard.mu.Unlock()
}

func (s *iterativeRTTStore) len() int {
	if s == nil {
		return 0
	}
	total := 0
	for i := range s.shards {
		shard := &s.shards[i]
		shard.mu.RLock()
		total += len(shard.states)
		shard.mu.RUnlock()
	}
	return total
}

func (s *iterativeRTTStore) shard(key string) *iterativeRTTShard {
	hash := uint32(2166136261)
	for i := 0; i < len(key); i++ {
		hash ^= uint32(key[i])
		hash *= 16777619
	}
	return &s.shards[hash%uint32(len(s.shards))]
}

func rttStateLocked(shard *iterativeRTTShard, key string) *iterativeRTTState {
	state := shard.states[key]
	if state == nil {
		state = &iterativeRTTState{}
		shard.states[key] = state
	}
	return state
}

func (r *iterativeResolver) Resolve(ctx context.Context, qname string, qtype uint16) (*dns.Msg, error) {
	if done := startIterativeTiming("Iterative_Resolve"); done != nil {
		defer done()
	}
	qname = normalizeIterativeName(qname)
	return r.resolveWithStack(ctx, qname, qtype, 0, make(map[string]struct{}))
}

func iterativeDomainTimeout(config *Config) time.Duration {
	timeout := config.IterativeTimeout
	if timeout <= 0 {
		timeout = 350 * time.Millisecond
	}
	deadline := timeout * 8
	if deadline < 2*time.Second {
		return 2 * time.Second
	}
	if deadline > 5*time.Second {
		return 5 * time.Second
	}
	return deadline
}

func (r *iterativeResolver) resolveWithStack(ctx context.Context, qname string, qtype uint16, depth int, stack map[string]struct{}) (*dns.Msg, error) {
	if depth > r.maxDepth {
		atomic.AddUint64(&r.depthExceeded, 1)
		return nil, fmt.Errorf("iterative depth exceeded while resolving %s/%d", qname, qtype)
	}

	original := normalizeIterativeName(qname)
	current := original
	cnameChain := make([]dns.RR, 0, 2)

	for cnameDepth := 0; cnameDepth < iterativeMaxCNAME; cnameDepth++ {
		stackKey := iterativeStackKey(current, qtype)
		if _, exists := stack[stackKey]; exists {
			return nil, fmt.Errorf("iterative dependency cycle at %s", stackKey)
		}
		stack[stackKey] = struct{}{}
		msg, err := r.resolveTerminal(ctx, current, qtype, depth, stack)
		delete(stack, stackKey)
		if err != nil {
			return nil, err
		}

		if msg.Rcode != dns.RcodeSuccess {
			return mergeIterativeAnswer(original, qtype, cnameChain, msg), nil
		}
		if hasAnswerType(msg, current, qtype) {
			return mergeIterativeAnswer(original, qtype, cnameChain, msg), nil
		}

		cnameRR, target := firstCNAME(msg, current)
		if cnameRR == nil {
			if isNoData(msg) {
				atomic.AddUint64(&r.nodata, 1)
			}
			return mergeIterativeAnswer(original, qtype, cnameChain, msg), nil
		}

		if r.cnameMode == iterativeCNAMEStop {
			atomic.AddUint64(&r.cnameStops, 1)
			return mergeIterativeAnswer(original, qtype, cnameChain, msg), nil
		}

		atomic.AddUint64(&r.cnameChases, 1)
		cnameChain = append(cnameChain, dns.Copy(cnameRR))
		current = normalizeIterativeName(target)
	}

	return nil, fmt.Errorf("CNAME chain exceeded %d links for %s", iterativeMaxCNAME, original)
}

func (r *iterativeResolver) resolveTerminal(ctx context.Context, qname string, qtype uint16, depth int, stack map[string]struct{}) (*dns.Msg, error) {
	if done := startIterativeTiming("Iterative_ResolveTerminal"); done != nil {
		defer done()
	}
	cut := r.closestCachedCut(qname)
	for step := 0; step < r.maxDepth; step++ {
		if !r.qnameMinimize {
			if zone, ok := coalescableDelegationZone(qname, cut.Name); ok {
				nextCut, sharedCut, err := r.resolveDelegationCutCoalesced(ctx, cut, qname, qtype, zone, depth, stack)
				if err != nil {
					return nil, err
				}
				if sharedCut {
					cut = nextCut
					continue
				}
			}
		}

		queryName, queryType := r.queryForCut(qname, qtype, cut.Name)
		msg, err := r.queryZoneCut(ctx, cut, queryName, queryType)
		if err != nil {
			return nil, err
		}
		if msg.Rcode == dns.RcodeNameError {
			atomic.AddUint64(&r.nxdomain, 1)
			return msg, nil
		}
		if msg.Rcode != dns.RcodeSuccess {
			return msg, nil
		}
		if queryName != qname && isPositiveMinimizedResponse(msg, queryName) {
			cut = iterativeZoneCut{Name: queryName, Servers: cut.Servers, Expires: time.Now().Add(iterativeDefaultTTL)}
			r.cacheCut(cut)
			continue
		}
		if isFinalIterativeResponse(msg, qname, qtype) {
			if isNoData(msg) {
				atomic.AddUint64(&r.nodata, 1)
			}
			return msg, nil
		}

		referral, ok := extractReferral(msg, qname, cut.Name)
		if !ok {
			return msg, nil
		}
		atomic.AddUint64(&r.referrals, 1)

		nextServers := extractGlueServers(msg, referral, cut.Name)
		if len(nextServers) == 0 {
			atomic.AddUint64(&r.glueMisses, 1)
			nextServers = r.resolveNameServerAddresses(ctx, referral, depth+1, stack)
		} else {
			atomic.AddUint64(&r.glueHits, uint64(len(nextServers)))
		}
		if len(nextServers) == 0 {
			return nil, fmt.Errorf("no usable IPv4 glue or address records for delegation %s", referral.Zone)
		}

		cut = iterativeZoneCut{
			Name:    referral.Zone,
			Servers: nextServers,
			Expires: time.Now().Add(ttlDuration(referral.TTL)),
		}
		r.cacheCut(cut)
	}

	atomic.AddUint64(&r.depthExceeded, 1)
	return nil, fmt.Errorf("iterative referral depth exceeded for %s", qname)
}

func (r *iterativeResolver) resolveDelegationCutCoalesced(ctx context.Context, cut iterativeZoneCut, qname string, qtype uint16, zone string, depth int, stack map[string]struct{}) (iterativeZoneCut, bool, error) {
	if done := startIterativeTiming("Iterative_CutCoalesce"); done != nil {
		defer done()
	}
	if cached, ok := r.closestCachedCutBelow(qname, cut.Name); ok {
		return cached, true, nil
	}

	key := "cut|" + cut.Name + "|" + zone
	value, err, shared := r.cutGroup.Do(key, func() (any, error) {
		if cached, ok := r.closestCachedCutBelow(qname, cut.Name); ok {
			return cached, nil
		}

		lookupName := zone
		lookupType := uint16(dns.TypeNS)
		if lookupName == "" {
			lookupName = qname
			lookupType = qtype
		}
		msg, err := r.queryZoneCut(ctx, cut, lookupName, lookupType)
		if err != nil {
			return iterativeZoneCut{}, err
		}
		if msg.Rcode != dns.RcodeSuccess || isFinalIterativeResponse(msg, qname, qtype) {
			return iterativeZoneCut{}, errIterativeCoalesceMiss
		}
		referral, ok := extractReferral(msg, qname, cut.Name)
		if !ok {
			return iterativeZoneCut{}, errIterativeCoalesceMiss
		}
		atomic.AddUint64(&r.referrals, 1)

		nextServers := extractGlueServers(msg, referral, cut.Name)
		if len(nextServers) > 0 {
			atomic.AddUint64(&r.glueHits, uint64(len(nextServers)))
		}
		return iterativeDelegationLookup{referral: referral, servers: nextServers}, nil
	})
	if shared {
		atomic.AddUint64(&r.cutCoalesced, 1)
	}
	if err != nil {
		if errors.Is(err, errIterativeCoalesceMiss) {
			return iterativeZoneCut{}, false, nil
		}
		return iterativeZoneCut{}, false, err
	}
	nextCut, ok := value.(iterativeZoneCut)
	if !ok || nextCut.Name == "" || len(nextCut.Servers) == 0 {
		lookup, lookupOK := value.(iterativeDelegationLookup)
		if !lookupOK || lookup.referral.Zone == "" {
			return iterativeZoneCut{}, false, fmt.Errorf("invalid coalesced delegation cut for %s", zone)
		}
		nextServers := lookup.servers
		if len(nextServers) == 0 {
			atomic.AddUint64(&r.glueMisses, 1)
			nextServers = r.resolveNameServerAddresses(ctx, lookup.referral, depth+1, stack)
		}
		if len(nextServers) == 0 {
			return iterativeZoneCut{}, false, fmt.Errorf("no usable IPv4 glue or address records for delegation %s", lookup.referral.Zone)
		}
		nextCut = iterativeZoneCut{
			Name:    lookup.referral.Zone,
			Servers: nextServers,
			Expires: time.Now().Add(ttlDuration(lookup.referral.TTL)),
		}
		r.cacheCut(nextCut)
	}
	return nextCut, true, nil
}

func (r *iterativeResolver) queryForCut(qname string, qtype uint16, cutName string) (string, uint16) {
	if !r.qnameMinimize || cutName == "." {
		return qname, qtype
	}
	minimized := minimizeQName(qname, cutName)
	if minimized != qname {
		return minimized, dns.TypeNS
	}
	return qname, qtype
}

func (r *iterativeResolver) queryZoneCut(ctx context.Context, cut iterativeZoneCut, qname string, qtype uint16) (*dns.Msg, error) {
	if done := startIterativeTiming("Iterative_QueryZoneCut"); done != nil {
		defer done()
	}
	if transport, ok := r.packetExchange.(*iterativeXDPTransport); ok {
		return r.queryZoneCutXDP(ctx, transport, cut, qname, qtype)
	}
	var lastResponse *dns.Msg
	var lastErr error

	queryCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type queryResult struct {
		index  int
		server iterativeNameServer
		msg    *dns.Msg
		err    error
	}

	servers := r.orderedAuthorityServersForQueryInto(cut.Name, qname, cut.Servers, nil)
	if len(servers) == 0 {
		return nil, fmt.Errorf("no servers available for zone cut %s", cut.Name)
	}
	atomic.AddUint64(&r.fanoutGroups, 1)
	atomic.AddUint64(&r.fanoutServers, uint64(len(servers)))
	observeIterativeFanoutMax(&r.fanoutMax, uint64(len(servers)))
	resultCh := make(chan queryResult, len(servers))
	startedCh := make(chan struct{}, len(servers))

	for i, server := range servers {
		if i > 0 {
			atomic.AddUint64(&r.authorityHedges, 1)
		}
		go func(index int, server iterativeNameServer) {
			ready := false
			markReady := func() {
				if ready {
					return
				}
				ready = true
				startedCh <- struct{}{}
			}
			msg, err := r.exchangeWithSent(queryCtx, server, cut.Name, qname, qtype, false, markReady)
			markReady()
			resultCh <- queryResult{index: index, server: server, msg: msg, err: err}
		}(i, server)
	}

	var barrierStart time.Time
	if performanceEnabled.Load() {
		barrierStart = time.Now()
	}
	for started := 0; started < len(servers); started++ {
		select {
		case <-startedCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if performanceEnabled.Load() {
		recordTiming("Iterative_QueryZoneCut_SendBarrier", time.Since(barrierStart))
	}

	completed := 0
	var resultWaitStart time.Time
	if performanceEnabled.Load() {
		resultWaitStart = time.Now()
	}
	for completed < len(servers) {
		select {
		case result := <-resultCh:
			completed++
			if errors.Is(result.err, context.Canceled) {
				continue
			}
			if result.err != nil {
				lastErr = result.err
				continue
			}
			if result.msg == nil {
				lastErr = fmt.Errorf("empty DNS response from %s", result.server.IP)
				continue
			}
			if result.msg.Truncated {
				atomic.AddUint64(&r.truncated, 1)
			}
			if result.msg.Rcode == dns.RcodeServerFailure || result.msg.Rcode == dns.RcodeRefused {
				if result.msg.Rcode == dns.RcodeServerFailure {
					atomic.AddUint64(&r.servfail, 1)
				} else {
					atomic.AddUint64(&r.refused, 1)
				}
				r.recordServerFailure(cut.Name, result.server.IP)
				lastResponse = result.msg
				continue
			}
			if result.index > 0 {
				atomic.AddUint64(&r.authorityWins, 1)
			}
			if performanceEnabled.Load() {
				recordTiming("Iterative_QueryZoneCut_ResultWait", time.Since(resultWaitStart))
			}
			cancel()
			return result.msg, nil

		case <-ctx.Done():
			return nil, ctx.Err()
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

type iterativeScoredServer struct {
	server iterativeNameServer
	score  float64
	index  int
}

func (r *iterativeResolver) orderedAuthorityServers(zone string, servers []iterativeNameServer) []iterativeNameServer {
	return r.orderedAuthorityServersInto(zone, servers, nil)
}

func (r *iterativeResolver) orderedAuthorityServersInto(zone string, servers []iterativeNameServer, ordered []iterativeNameServer) []iterativeNameServer {
	return r.orderedAuthorityServersForQueryInto(zone, "", servers, ordered)
}

func (r *iterativeResolver) orderedAuthorityServersForQueryInto(zone string, qname string, servers []iterativeNameServer, ordered []iterativeNameServer) []iterativeNameServer {
	if len(servers) <= 1 {
		ordered = ordered[:0]
		return append(ordered, servers...)
	}
	now := time.Now()
	limit := len(servers)
	if r.authorityFanout > 0 && r.authorityFanout < limit {
		limit = r.authorityFanout
	}
	tieOffset := iterativeAuthorityTieOffset(qname, len(servers))

	if limit < len(servers) {
		var topBuf [8]iterativeScoredServer
		top := topBuf[:0]
		if limit > len(topBuf) {
			top = make([]iterativeScoredServer, 0, limit)
		}
		for i, server := range servers {
			entry := iterativeScoredServer{
				server: server,
				score:  r.authorityScore(zone, server.IP, now),
				index:  iterativeRotatedAuthorityRank(i, tieOffset, len(servers)),
			}
			if len(top) < limit {
				top = append(top, entry)
				for j := len(top) - 1; j > 0 && iterativeScoredServerBetter(top[j], top[j-1]); j-- {
					top[j], top[j-1] = top[j-1], top[j]
				}
				continue
			}
			if !iterativeScoredServerBetter(entry, top[len(top)-1]) {
				continue
			}
			top[len(top)-1] = entry
			for j := len(top) - 1; j > 0 && iterativeScoredServerBetter(top[j], top[j-1]); j-- {
				top[j], top[j-1] = top[j-1], top[j]
			}
		}

		ordered = ordered[:0]
		for _, entry := range top {
			ordered = append(ordered, entry.server)
		}
		return ordered
	}

	scored := make([]iterativeScoredServer, 0, len(servers))
	for i, server := range servers {
		scored = append(scored, iterativeScoredServer{
			server: server,
			score:  r.authorityScore(zone, server.IP, now),
			index:  iterativeRotatedAuthorityRank(i, tieOffset, len(servers)),
		})
	}

	sort.SliceStable(scored, func(i int, j int) bool {
		return iterativeScoredServerBetter(scored[i], scored[j])
	})

	ordered = ordered[:0]
	for _, entry := range scored[:limit] {
		ordered = append(ordered, entry.server)
	}
	return ordered
}

func iterativeAuthorityTieOffset(qname string, serverCount int) int {
	if qname == "" || serverCount <= 2 {
		return 0
	}
	hash := uint32(2166136261)
	for i := 0; i < len(qname); i++ {
		hash ^= uint32(qname[i])
		hash *= 16777619
	}
	return int(hash % uint32(serverCount))
}

func iterativeRotatedAuthorityRank(index int, offset int, serverCount int) int {
	if offset == 0 || serverCount <= 1 {
		return index
	}
	return (index - offset + serverCount) % serverCount
}

func (r *iterativeResolver) authorityScore(zone string, ip string, now time.Time) float64 {
	if r.zoneRTT {
		if score, ok := r.zoneRtt.score(iterativeAuthorityKey(zone, ip), now); ok {
			return score
		}
	}
	score, _ := r.rtt.score(ip, now)
	return score
}

func iterativeScoredServerBetter(left iterativeScoredServer, right iterativeScoredServer) bool {
	if left.score == right.score {
		return left.index < right.index
	}
	return left.score > right.score
}

func (r *iterativeResolver) exchange(ctx context.Context, server iterativeNameServer, cutName string, qname string, qtype uint16, tcp bool) (*dns.Msg, error) {
	return r.exchangeWithSent(ctx, server, cutName, qname, qtype, tcp, nil)
}

func (r *iterativeResolver) exchangeWithSent(ctx context.Context, server iterativeNameServer, cutName string, qname string, qtype uint16, tcp bool, onSent func()) (*dns.Msg, error) {
	if !tcp && r.packetExchange != nil {
		return r.exchangeAF_XDPWithSent(ctx, server, cutName, qname, qtype, onSent)
	}

	msg := new(dns.Msg)
	msg.SetQuestion(qname, qtype)
	msg.RecursionDesired = false
	msg.CheckingDisabled = true
	msg.SetEdns0(1232, false)

	packed, _ := msg.Pack()
	atomic.AddUint64(&r.txPayloadBytes, uint64(len(packed)))
	atomic.AddUint64(&r.queries, 1)
	r.recordCutQuery(cutName)
	if onSent != nil {
		onSent()
	}

	network := "udp"
	if tcp {
		network = "tcp"
	}
	client := &dns.Client{
		Net:            network,
		Timeout:        r.timeout,
		SingleInflight: true,
		UDPSize:        1232,
	}
	address := net.JoinHostPort(server.IP, "53")
	queryCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	start := time.Now()
	response, _, err := client.ExchangeContext(queryCtx, msg, address)
	rtt := time.Since(start)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(queryCtx.Err(), context.Canceled) {
			return nil, err
		}
		atomic.AddUint64(&r.queryErrors, 1)
		if errors.Is(queryCtx.Err(), context.DeadlineExceeded) || isDNSTimeout(err) {
			atomic.AddUint64(&r.timeouts, 1)
			r.recordServerTimeout(cutName, server.IP)
		} else {
			r.recordServerFailure(cutName, server.IP)
		}
		return nil, err
	}
	if response == nil {
		atomic.AddUint64(&r.queryErrors, 1)
		r.recordServerFailure(cutName, server.IP)
		return nil, fmt.Errorf("empty DNS response from %s", server.IP)
	}
	responseWire, _ := response.Pack()
	atomic.AddUint64(&r.rxPayloadBytes, uint64(len(responseWire)))
	atomic.AddUint64(&r.responses, 1)
	r.recordServerSuccess(cutName, server.IP, rtt)

	if response.Id != msg.Id {
		atomic.AddUint64(&r.queryErrors, 1)
		r.recordServerFailure(cutName, server.IP)
		return nil, fmt.Errorf("mismatched DNS ID from %s", server.IP)
	}

	return response, nil
}

func (r *iterativeResolver) exchangeAF_XDP(ctx context.Context, server iterativeNameServer, cutName string, qname string, qtype uint16) (*dns.Msg, error) {
	return r.exchangeAF_XDPWithSent(ctx, server, cutName, qname, qtype, nil)
}

func (r *iterativeResolver) exchangeAF_XDPWithSent(ctx context.Context, server iterativeNameServer, cutName string, qname string, qtype uint16, onSent func()) (*dns.Msg, error) {
	if done := startIterativeTiming("Iterative_ExchangeAF_XDP"); done != nil {
		defer done()
	}
	sentRecorded := false
	recordSent := func(stats iterativeExchangeStats) {
		if !stats.Sent || sentRecorded {
			return
		}
		sentRecorded = true
		if onSent != nil {
			onSent()
		}
		atomic.AddUint64(&r.txPayloadBytes, stats.TxPayloadBytes)
		atomic.AddUint64(&r.queries, 1)
		r.recordCutQuery(cutName)
	}

	var msg *dns.Msg
	var stats iterativeExchangeStats
	var err error
	if exchange, ok := r.packetExchange.(iterativePacketExchangeWithSent); ok {
		msg, stats, err = exchange.ExchangeWithSent(ctx, server, qname, qtype, r.timeout, recordSent)
	} else {
		msg, stats, err = r.packetExchange.Exchange(ctx, server, qname, qtype, r.timeout)
	}
	recordSent(stats)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
			return nil, err
		}
		atomic.AddUint64(&r.queryErrors, 1)
		if stats.Timeout || isDNSTimeout(err) {
			atomic.AddUint64(&r.timeouts, 1)
			r.recordServerTimeout(cutName, server.IP)
		} else {
			r.recordServerFailure(cutName, server.IP)
		}
		return nil, err
	}
	if msg == nil {
		atomic.AddUint64(&r.queryErrors, 1)
		r.recordServerFailure(cutName, server.IP)
		return nil, fmt.Errorf("empty DNS response from %s", server.IP)
	}
	atomic.AddUint64(&r.rxPayloadBytes, stats.RxPayloadBytes)
	atomic.AddUint64(&r.responses, 1)
	r.recordServerSuccess(cutName, server.IP, stats.RTT)
	return msg, nil
}

func (r *iterativeResolver) recordCutQuery(cutName string) {
	switch labelCount(cutName) {
	case 0:
		atomic.AddUint64(&r.rootQueries, 1)
	case 1:
		atomic.AddUint64(&r.tldQueries, 1)
	default:
		atomic.AddUint64(&r.authQueries, 1)
	}
}

func (r *iterativeResolver) closestCachedCut(qname string) iterativeZoneCut {
	now := time.Now()
	qname = normalizeIterativeName(qname)

	r.cacheMu.RLock()
	defer r.cacheMu.RUnlock()
	var best iterativeZoneCut
	forEachCandidateSuffix(qname, func(suffix string) bool {
		cut, ok := r.cutCache[suffix]
		if !ok || len(cut.Servers) == 0 {
			return true
		}
		if !cut.Expires.IsZero() && now.After(cut.Expires) {
			return true
		}
		atomic.AddUint64(&r.cutCacheHits, 1)
		best = cut
		return false
	})
	if len(best.Servers) > 0 {
		return best
	}
	atomic.AddUint64(&r.cutCacheMisses, 1)
	return r.cutCache["."]
}

func (r *iterativeResolver) closestCachedCutBelow(qname string, cutName string) (iterativeZoneCut, bool) {
	now := time.Now()
	qname = normalizeIterativeName(qname)
	cutName = normalizeIterativeName(cutName)

	r.cacheMu.RLock()
	defer r.cacheMu.RUnlock()
	var best iterativeZoneCut
	forEachCandidateSuffix(qname, func(suffix string) bool {
		if suffix == cutName || suffix == "." {
			return false
		}
		cut, ok := r.cutCache[suffix]
		if !ok || len(cut.Servers) == 0 {
			return true
		}
		if !cut.Expires.IsZero() && now.After(cut.Expires) {
			return true
		}
		atomic.AddUint64(&r.cutCacheHits, 1)
		best = cut
		return false
	})
	return best, len(best.Servers) > 0
}

func (r *iterativeResolver) cacheCut(cut iterativeZoneCut) {
	if cut.Name == "" || len(cut.Servers) == 0 {
		return
	}
	cut.Name = normalizeIterativeName(cut.Name)
	cut.Servers = dedupeIterativeServers(cut.Servers)
	r.cacheMu.Lock()
	r.cutCache[cut.Name] = cut
	r.cacheMu.Unlock()
}

func (r *iterativeResolver) resolveNameServerAddresses(ctx context.Context, referral iterativeReferral, depth int, stack map[string]struct{}) []iterativeNameServer {
	if done := startIterativeTiming("Iterative_NSAddressBatch"); done != nil {
		defer done()
	}
	servers := make([]iterativeNameServer, 0, len(referral.Names))
	misses := make([]string, 0, len(referral.Names))
	immediateTarget := r.iterativeReferralImmediateTarget(len(referral.Names))
	for _, nsName := range referral.Names {
		addrs, ok := r.cachedAddresses(nsName)
		if !ok {
			misses = append(misses, normalizeIterativeName(nsName))
			continue
		}
		atomic.AddUint64(&r.addrCacheHits, 1)
		servers = appendAddressServers(servers, nsName, addrs)
		servers = limitIterativeServers(servers, iterativeMaxResolvedReferralServers)
		if iterativeMaxResolvedReferralServers > 0 && len(servers) >= iterativeMaxResolvedReferralServers {
			return servers
		}
	}
	if len(misses) == 0 {
		return limitIterativeServers(servers, iterativeMaxResolvedReferralServers)
	}
	if immediateTarget > 0 && len(servers) >= immediateTarget {
		r.recordAddressEarlyReturn(len(servers))
		r.resolveRemainingNameServerAddressesInBackground(ctx, referral, misses, depth, stack, servers)
		return limitIterativeServers(servers, iterativeMaxResolvedReferralServers)
	}

	resultCh := make(chan iterativeAddressResult, len(misses))
	launched := 0
	completed := 0

	launch := func() bool {
		if launched >= len(misses) {
			return false
		}
		nsName := misses[launched]
		launched++
		r.launchNameServerAddressLookup(ctx, resultCh, nsName, depth, stack)
		return true
	}

	for launched < len(misses) {
		launch()
	}
	for completed < launched {
		select {
		case result := <-resultCh:
			completed++
			servers = append(servers, result.servers...)
			servers = limitIterativeServers(servers, iterativeMaxResolvedReferralServers)
			if iterativeMaxResolvedReferralServers > 0 && len(servers) >= iterativeMaxResolvedReferralServers {
				return servers
			}
			if immediateTarget > 0 && len(servers) >= immediateTarget && completed < launched {
				r.recordAddressEarlyReturn(len(servers))
				r.finishNameServerAddressBatchInBackground(ctx, referral, resultCh, completed, launched, servers)
				return servers
			}
		case <-ctx.Done():
			return limitIterativeServers(servers, iterativeMaxResolvedReferralServers)
		}
	}

	return limitIterativeServers(servers, iterativeMaxResolvedReferralServers)
}

func (r *iterativeResolver) iterativeReferralImmediateTarget(nameCount int) int {
	if r.referralImmediateServers <= 0 || nameCount <= 0 {
		return 0
	}
	return minInt(r.referralImmediateServers, nameCount)
}

type iterativeAddressResult struct {
	servers []iterativeNameServer
}

func (r *iterativeResolver) launchNameServerAddressLookup(ctx context.Context, resultCh chan<- iterativeAddressResult, nsName string, depth int, stack map[string]struct{}) {
	go func() {
		addrs := r.resolveNameServerAddressCoalesced(ctx, nsName, depth, cloneIterativeStack(stack))
		result := iterativeAddressResult{servers: appendAddressServers(nil, nsName, addrs)}
		select {
		case resultCh <- result:
		case <-ctx.Done():
		}
	}()
}

func (r *iterativeResolver) recordAddressEarlyReturn(serverCount int) {
	atomic.AddUint64(&r.addrEarlyReturns, 1)
	atomic.AddUint64(&r.addrImmediateServers, uint64(serverCount))
}

func (r *iterativeResolver) resolveRemainingNameServerAddressesInBackground(ctx context.Context, referral iterativeReferral, misses []string, depth int, stack map[string]struct{}, servers []iterativeNameServer) {
	if len(misses) == 0 {
		return
	}
	bgCtx, cancel := r.addressBackgroundContext(ctx)
	resultCh := make(chan iterativeAddressResult, len(misses))
	for _, nsName := range misses {
		r.launchNameServerAddressLookup(bgCtx, resultCh, nsName, depth, stack)
	}
	atomic.AddUint64(&r.addrBackgroundBatches, 1)
	go func() {
		defer cancel()
		r.drainNameServerAddressBatch(bgCtx, referral, resultCh, 0, len(misses), servers)
	}()
}

func (r *iterativeResolver) finishNameServerAddressBatchInBackground(ctx context.Context, referral iterativeReferral, resultCh <-chan iterativeAddressResult, completed int, launched int, servers []iterativeNameServer) {
	if completed >= launched {
		return
	}
	atomic.AddUint64(&r.addrBackgroundBatches, 1)
	go r.drainNameServerAddressBatch(ctx, referral, resultCh, completed, launched, servers)
}

func (r *iterativeResolver) drainNameServerAddressBatch(ctx context.Context, referral iterativeReferral, resultCh <-chan iterativeAddressResult, completed int, launched int, servers []iterativeNameServer) {
	merged := limitIterativeServers(append([]iterativeNameServer(nil), servers...), iterativeMaxResolvedReferralServers)
	initialCount := len(merged)
	for completed < launched {
		select {
		case result := <-resultCh:
			completed++
			if len(result.servers) == 0 {
				continue
			}
			merged = append(merged, result.servers...)
			merged = limitIterativeServers(merged, iterativeMaxResolvedReferralServers)
		case <-ctx.Done():
			return
		}
	}
	if len(merged) <= initialCount {
		return
	}
	atomic.AddUint64(&r.addrBackgroundServers, uint64(len(merged)-initialCount))
	r.cacheCut(iterativeZoneCut{
		Name:    referral.Zone,
		Servers: merged,
		Expires: time.Now().Add(ttlDuration(referral.TTL)),
	})
	atomic.AddUint64(&r.addrBackgroundCutUpdates, 1)
}

func (r *iterativeResolver) addressBackgroundContext(parent context.Context) (context.Context, context.CancelFunc) {
	base := r.backgroundCtx
	if base == nil {
		base = parent
	}
	timeout := r.timeout * 4
	if timeout < time.Second {
		timeout = time.Second
	}
	if timeout > 3*time.Second {
		timeout = 3 * time.Second
	}
	return context.WithTimeout(base, timeout)
}

func (r *iterativeResolver) resolveNameServerAddressCoalesced(ctx context.Context, nsName string, depth int, stack map[string]struct{}) []string {
	if done := startIterativeTiming("Iterative_NSAddressResolve"); done != nil {
		defer done()
	}
	nsName = normalizeIterativeName(nsName)
	if _, exists := stack[iterativeStackKey(nsName, dns.TypeA)]; exists {
		return nil
	}
	value, err, shared := r.addrGroup.Do("addr|"+nsName, func() (any, error) {
		addrs, ok := r.cachedAddresses(nsName)
		if ok {
			atomic.AddUint64(&r.addrCacheHits, 1)
			return addrs, nil
		}
		atomic.AddUint64(&r.addrCacheMisses, 1)
		msg, err := r.resolveWithStack(ctx, nsName, dns.TypeA, depth, stack)
		if err != nil {
			return nil, err
		}
		addrs = extractARecords(msg, nsName)
		if len(addrs) > 0 {
			r.cacheAddresses(nsName, addrs, answerMinTTL(msg, iterativeDefaultTTL))
		}
		return addrs, nil
	})
	if shared {
		atomic.AddUint64(&r.addrCoalesced, 1)
	}
	if err != nil {
		return nil
	}
	addrs, ok := value.([]string)
	if !ok {
		return nil
	}
	return addrs
}

func (r *iterativeResolver) cachedAddresses(nsName string) ([]string, bool) {
	nsName = normalizeIterativeName(nsName)
	now := time.Now()

	r.cacheMu.RLock()
	set, ok := r.addrCache[nsName]
	r.cacheMu.RUnlock()
	if !ok || len(set.Addrs) == 0 {
		return nil, false
	}
	if !set.Expires.IsZero() && now.After(set.Expires) {
		return nil, false
	}
	return append([]string(nil), set.Addrs...), true
}

func (r *iterativeResolver) cacheAddresses(nsName string, addrs []string, ttl time.Duration) {
	nsName = normalizeIterativeName(nsName)
	if len(addrs) == 0 {
		return
	}
	r.cacheMu.Lock()
	r.addrCache[nsName] = iterativeAddressSet{
		Addrs:   dedupeIPs(addrs),
		Expires: time.Now().Add(ttl),
	}
	r.cacheMu.Unlock()
}

func iterativeServerScore(state *iterativeRTTState, now time.Time) float64 {
	if state == nil {
		return 10
	}
	if !state.DeadUntil.IsZero() && now.Before(state.DeadUntil) {
		return -1000
	}
	rttPenalty := 0.0
	if state.SRTT > 0 {
		rttPenalty = float64(state.SRTT) / float64(time.Second)
	}
	timeoutPenalty := float64(state.ConsecutiveTimeouts) * 2
	successes := atomic.LoadUint64(&state.Successes)
	failures := atomic.LoadUint64(&state.Failures)
	successRate := 0.50
	if successes+failures > 0 {
		successRate = float64(successes) / float64(successes+failures)
	}
	return (10 * successRate) - rttPenalty - timeoutPenalty
}

func (r *iterativeResolver) recordServerSuccess(zone string, ip string, sample time.Duration) {
	r.rtt.recordSuccess(ip, sample)
	if r.zoneRTT {
		r.zoneRtt.recordSuccess(iterativeAuthorityKey(zone, ip), sample)
	}
}

func recordRTTSuccess(state *iterativeRTTState, sample time.Duration) {
	if state.SRTT == 0 {
		state.SRTT = sample
		state.Variance = sample / 2
	} else {
		delta := absDuration(state.SRTT - sample)
		state.Variance = (3*state.Variance + delta) / 4
		state.SRTT = (7*state.SRTT + sample) / 8
	}
	state.ConsecutiveTimeouts = 0
	state.DeadUntil = time.Time{}
	atomic.AddUint64(&state.Successes, 1)
}

func (r *iterativeResolver) recordServerTimeout(zone string, ip string) {
	r.rtt.recordTimeout(ip, r.timeout)
	if r.zoneRTT {
		r.zoneRtt.recordTimeout(iterativeAuthorityKey(zone, ip), r.timeout)
	}
}

func recordRTTTimeout(state *iterativeRTTState, timeout time.Duration) {
	state.ConsecutiveTimeouts++
	atomic.AddUint64(&state.Failures, 1)
	if state.ConsecutiveTimeouts >= 3 {
		backoff := time.Duration(1<<minInt(int(state.ConsecutiveTimeouts-3), 5)) * timeout
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
		state.DeadUntil = time.Now().Add(backoff)
	}
}

func (r *iterativeResolver) recordServerFailure(zone string, ip string) {
	r.rtt.recordFailure(ip)
	if r.zoneRTT {
		r.zoneRtt.recordFailure(iterativeAuthorityKey(zone, ip))
	}
}

func (r *iterativeResolver) Snapshot(durationSeconds float64) iterativeResolverSnapshot {
	txBytes := atomic.LoadUint64(&r.txPayloadBytes)
	rxBytes := atomic.LoadUint64(&r.rxPayloadBytes)
	fanoutGroups := atomic.LoadUint64(&r.fanoutGroups)
	fanoutServers := atomic.LoadUint64(&r.fanoutServers)
	addrEarlyReturns := atomic.LoadUint64(&r.addrEarlyReturns)
	addrImmediateServers := atomic.LoadUint64(&r.addrImmediateServers)
	r.cacheMu.RLock()
	cutCacheSize := len(r.cutCache)
	addrCacheSize := len(r.addrCache)
	r.cacheMu.RUnlock()
	trackedServers := r.rtt.len()
	return iterativeResolverSnapshot{
		Queries:                  atomic.LoadUint64(&r.queries),
		Responses:                atomic.LoadUint64(&r.responses),
		QueryErrors:              atomic.LoadUint64(&r.queryErrors),
		Timeouts:                 atomic.LoadUint64(&r.timeouts),
		RootQueries:              atomic.LoadUint64(&r.rootQueries),
		TLDQueries:               atomic.LoadUint64(&r.tldQueries),
		AuthQueries:              atomic.LoadUint64(&r.authQueries),
		Referrals:                atomic.LoadUint64(&r.referrals),
		GlueHits:                 atomic.LoadUint64(&r.glueHits),
		GlueMisses:               atomic.LoadUint64(&r.glueMisses),
		CutCacheHits:             atomic.LoadUint64(&r.cutCacheHits),
		CutCacheMisses:           atomic.LoadUint64(&r.cutCacheMisses),
		AddrCacheHits:            atomic.LoadUint64(&r.addrCacheHits),
		AddrCacheMisses:          atomic.LoadUint64(&r.addrCacheMisses),
		TCPFallbacks:             atomic.LoadUint64(&r.tcpFallbacks),
		Truncated:                atomic.LoadUint64(&r.truncated),
		CNAMEChases:              atomic.LoadUint64(&r.cnameChases),
		CNAMEStops:               atomic.LoadUint64(&r.cnameStops),
		NXDOMAIN:                 atomic.LoadUint64(&r.nxdomain),
		NODATA:                   atomic.LoadUint64(&r.nodata),
		SERVFAIL:                 atomic.LoadUint64(&r.servfail),
		REFUSED:                  atomic.LoadUint64(&r.refused),
		DepthExceeded:            atomic.LoadUint64(&r.depthExceeded),
		TxPayloadBytes:           txBytes,
		RxPayloadBytes:           rxBytes,
		CutCoalesced:             atomic.LoadUint64(&r.cutCoalesced),
		AddrCoalesced:            atomic.LoadUint64(&r.addrCoalesced),
		AuthorityHedges:          atomic.LoadUint64(&r.authorityHedges),
		AuthorityWins:            atomic.LoadUint64(&r.authorityWins),
		FanoutGroups:             fanoutGroups,
		FanoutServers:            fanoutServers,
		FanoutMax:                atomic.LoadUint64(&r.fanoutMax),
		FanoutAverage:            ratio(fanoutServers, fanoutGroups),
		AddrEarlyReturns:         addrEarlyReturns,
		AddrImmediateServers:     addrImmediateServers,
		AddrImmediateAverage:     ratio(addrImmediateServers, addrEarlyReturns),
		AddrBackgroundBatches:    atomic.LoadUint64(&r.addrBackgroundBatches),
		AddrBackgroundServers:    atomic.LoadUint64(&r.addrBackgroundServers),
		AddrBackgroundCutUpdates: atomic.LoadUint64(&r.addrBackgroundCutUpdates),
		TxMBps:                   megabytesPerSecond(txBytes, durationSeconds),
		RxMBps:                   megabytesPerSecond(rxBytes, durationSeconds),
		TotalMBps:                megabytesPerSecond(txBytes+rxBytes, durationSeconds),
		CutCacheSize:             cutCacheSize,
		AddrCacheSize:            addrCacheSize,
		TrackedServers:           trackedServers,
	}
}

type iterativeReferral struct {
	Zone  string
	Names []string
	TTL   uint32
}

type iterativeDelegationLookup struct {
	referral iterativeReferral
	servers  []iterativeNameServer
}

func extractReferral(msg *dns.Msg, qname string, currentCut string) (iterativeReferral, bool) {
	if msg == nil || msg.Authoritative {
		return iterativeReferral{}, false
	}
	qname = normalizeIterativeName(qname)
	currentCut = normalizeIterativeName(currentCut)

	bestZone := ""
	bestTTL := uint32(0)
	bestLabels := -1
	names := make([]string, 0, len(msg.Ns))
	for _, rr := range msg.Ns {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		zone := normalizeIterativeName(ns.Hdr.Name)
		if zone == currentCut && currentCut != "." {
			continue
		}
		if zone != qname && !isStrictSubdomain(qname, zone) {
			continue
		}
		zoneLabels := labelCount(zone)
		if zoneLabels > bestLabels {
			bestZone = zone
			bestLabels = zoneLabels
			bestTTL = ns.Hdr.Ttl
			names = names[:0]
		}
		if zone == bestZone {
			names = append(names, normalizeIterativeName(ns.Ns))
			if bestTTL == 0 || ns.Hdr.Ttl < bestTTL {
				bestTTL = ns.Hdr.Ttl
			}
		}
	}
	if bestZone == "" {
		return iterativeReferral{}, false
	}
	return iterativeReferral{Zone: bestZone, Names: dedupeStrings(names), TTL: bestTTL}, true
}

func extractGlueServers(msg *dns.Msg, referral iterativeReferral, currentCut string) []iterativeNameServer {
	if msg == nil {
		return nil
	}
	currentCut = normalizeIterativeName(currentCut)
	servers := make([]iterativeNameServer, 0, len(referral.Names))
	for _, rr := range msg.Extra {
		a, ok := rr.(*dns.A)
		if !ok || a.A == nil || a.A.To4() == nil {
			continue
		}
		owner := normalizeIterativeName(a.Hdr.Name)
		if !containsDNSName(referral.Names, owner) {
			continue
		}
		if !isSameOrSubdomain(owner, referral.Zone) && !isSameOrSubdomain(owner, currentCut) {
			continue
		}
		ip := a.A.String()
		if !isUsableIPv4(ip) {
			continue
		}
		servers = append(servers, iterativeNameServer{Name: owner, IP: ip})
	}
	return dedupeIterativeServers(servers)
}

func containsDNSName(names []string, target string) bool {
	for _, name := range names {
		if strings.EqualFold(name, target) {
			return true
		}
	}
	return false
}

func isSameOrSubdomain(name string, parent string) bool {
	name = normalizeIterativeName(name)
	parent = normalizeIterativeName(parent)
	return name == parent || isStrictSubdomain(name, parent)
}

func hasAnswerType(msg *dns.Msg, qname string, qtype uint16) bool {
	qname = normalizeIterativeName(qname)
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		if strings.EqualFold(hdr.Name, qname) && hdr.Rrtype == qtype {
			return true
		}
	}
	return false
}

func firstCNAME(msg *dns.Msg, qname string) (*dns.CNAME, string) {
	qname = normalizeIterativeName(qname)
	for _, rr := range msg.Answer {
		cname, ok := rr.(*dns.CNAME)
		if ok && strings.EqualFold(cname.Hdr.Name, qname) {
			return cname, cname.Target
		}
	}
	return nil, ""
}

func isNoData(msg *dns.Msg) bool {
	if msg == nil || msg.Rcode != dns.RcodeSuccess || len(msg.Answer) > 0 {
		return false
	}
	for _, rr := range msg.Ns {
		if _, ok := rr.(*dns.SOA); ok {
			return true
		}
	}
	return false
}

func isFinalIterativeResponse(msg *dns.Msg, qname string, qtype uint16) bool {
	if msg == nil {
		return false
	}
	if hasAnswerType(msg, qname, qtype) {
		return true
	}
	if cname, _ := firstCNAME(msg, qname); cname != nil {
		return true
	}
	if msg.Authoritative {
		return true
	}
	return isNoData(msg)
}

func isPositiveMinimizedResponse(msg *dns.Msg, qname string) bool {
	if msg == nil || msg.Rcode != dns.RcodeSuccess {
		return false
	}
	qname = normalizeIterativeName(qname)
	for _, rr := range msg.Answer {
		hdr := rr.Header()
		if hdr.Rrtype == dns.TypeNS && strings.EqualFold(hdr.Name, qname) {
			return true
		}
	}
	return false
}

func mergeIterativeAnswer(original string, qtype uint16, cnameChain []dns.RR, msg *dns.Msg) *dns.Msg {
	if msg == nil {
		return nil
	}
	original = normalizeIterativeName(original)
	if len(cnameChain) == 0 {
		if len(msg.Question) != 1 || !strings.EqualFold(msg.Question[0].Name, original) || msg.Question[0].Qtype != qtype {
			msg.Question = []dns.Question{{Name: original, Qtype: qtype, Qclass: dns.ClassINET}}
		}
		return msg
	}

	answers := make([]dns.RR, 0, len(cnameChain)+len(msg.Answer))
	answers = append(answers, cnameChain...)
	answers = append(answers, msg.Answer...)
	msg.Question = []dns.Question{{Name: original, Qtype: qtype, Qclass: dns.ClassINET}}
	msg.Answer = answers
	return msg
}

func extractARecords(msg *dns.Msg, owner string) []string {
	owner = normalizeIterativeName(owner)
	addrs := make([]string, 0, 2)
	for _, rr := range msg.Answer {
		a, ok := rr.(*dns.A)
		if !ok || !strings.EqualFold(a.Hdr.Name, owner) {
			continue
		}
		ip := a.A.String()
		if isUsableIPv4(ip) {
			addrs = append(addrs, ip)
		}
	}
	return dedupeIPs(addrs)
}

func answerMinTTL(msg *dns.Msg, fallback time.Duration) time.Duration {
	if msg == nil {
		return fallback
	}
	minTTL := uint32(0)
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			ttl := rr.Header().Ttl
			if ttl == 0 {
				continue
			}
			if minTTL == 0 || ttl < minTTL {
				minTTL = ttl
			}
		}
	}
	if minTTL == 0 {
		return fallback
	}
	return ttlDuration(minTTL)
}

func ttlDuration(ttl uint32) time.Duration {
	if ttl == 0 {
		return iterativeDefaultTTL
	}
	duration := time.Duration(ttl) * time.Second
	if duration < time.Minute {
		return time.Minute
	}
	if duration > 24*time.Hour {
		return 24 * time.Hour
	}
	return duration
}

func normalizeIterativeName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || name == "." {
		return "."
	}
	needsLower := false
	for i := 0; i < len(name); i++ {
		if name[i] >= 'A' && name[i] <= 'Z' {
			needsLower = true
			break
		}
	}
	if needsLower {
		name = strings.ToLower(name)
	}
	if name[len(name)-1] == '.' {
		return name
	}
	return name + "."
}

func iterativeStackKey(qname string, qtype uint16) string {
	qname = normalizeIterativeName(qname)
	if qtype == dns.TypeA {
		return qname + "|1"
	}
	return qname + "|" + strconv.FormatUint(uint64(qtype), 10)
}

func iterativeAuthorityKey(zone string, ip string) string {
	return normalizeIterativeName(zone) + "\x00" + ip
}

func forEachCandidateSuffix(qname string, visit func(string) bool) {
	qname = normalizeIterativeName(qname)
	if qname == "." {
		visit(".")
		return
	}

	for start := 0; start < len(qname); {
		if !visit(qname[start:]) {
			return
		}
		nextDot := strings.IndexByte(qname[start:], '.')
		if nextDot < 0 {
			break
		}
		start += nextDot + 1
		if start >= len(qname) {
			break
		}
	}
	visit(".")
}

func minimizeQName(qname string, cutName string) string {
	qname = normalizeIterativeName(qname)
	cutName = normalizeIterativeName(cutName)
	if qname == "." || cutName == "." {
		labels := dns.SplitDomainName(qname)
		if len(labels) == 0 {
			return "."
		}
		return dns.Fqdn(labels[len(labels)-1])
	}
	if !dns.IsSubDomain(cutName, qname) || qname == cutName {
		return qname
	}
	qLabels := dns.SplitDomainName(qname)
	cLabels := dns.SplitDomainName(cutName)
	if len(qLabels) <= len(cLabels)+1 {
		return qname
	}
	start := len(qLabels) - len(cLabels) - 1
	return dns.Fqdn(strings.Join(qLabels[start:], "."))
}

func coalescableDelegationZone(qname string, cutName string) (string, bool) {
	if labelCount(cutName) > 1 {
		return "", false
	}
	zone, ok := delegationZoneBelowCut(qname, cutName)
	if !ok || zone == normalizeIterativeName(qname) {
		return "", false
	}
	return zone, true
}

func delegationZoneBelowCut(qname string, cutName string) (string, bool) {
	qname = normalizeIterativeName(qname)
	cutName = normalizeIterativeName(cutName)
	if qname == "." || qname == cutName {
		return "", false
	}

	if cutName == "." {
		nameEnd := len(qname) - 1
		if nameEnd <= 0 {
			return "", false
		}
		labelStart := strings.LastIndexByte(qname[:nameEnd], '.') + 1
		return qname[labelStart:], true
	}

	if !isStrictSubdomain(qname, cutName) {
		return "", false
	}

	dotBeforeCut := len(qname) - len(cutName) - 1
	if dotBeforeCut < 0 || qname[dotBeforeCut] != '.' {
		return "", false
	}
	prefix := qname[:dotBeforeCut]
	labelStart := strings.LastIndexByte(prefix, '.') + 1
	return qname[labelStart:], true
}

func isStrictSubdomain(qname string, parent string) bool {
	if parent == "." {
		return qname != "."
	}
	if qname == parent || !strings.HasSuffix(qname, parent) {
		return false
	}
	dotBeforeParent := len(qname) - len(parent) - 1
	return dotBeforeParent >= 0 && qname[dotBeforeParent] == '.'
}

func labelCount(name string) int {
	name = normalizeIterativeName(name)
	if name == "." {
		return 0
	}
	count := 0
	inLabel := false
	for i := 0; i < len(name); i++ {
		if name[i] == '.' {
			if inLabel {
				count++
				inLabel = false
			}
			continue
		}
		inLabel = true
	}
	if inLabel {
		count++
	}
	return count
}

func isUsableIPv4(ip string) bool {
	parsed := net.ParseIP(ip).To4()
	if parsed == nil {
		return false
	}
	var octets [4]byte
	copy(octets[:], parsed)
	return isUsableIPv4Bytes(octets)
}

func isUsableIPv4Bytes(ip [4]byte) bool {
	if ip[0] == 0 || ip[0] == 10 || ip[0] == 127 {
		return false
	}
	if ip[0] == 169 && ip[1] == 254 {
		return false
	}
	if ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31 {
		return false
	}
	if ip[0] == 192 && ip[1] == 168 {
		return false
	}
	return true
}

func dedupeIterativeServers(servers []iterativeNameServer) []iterativeNameServer {
	out := servers[:0]
	for _, server := range servers {
		server.Name = normalizeIterativeName(server.Name)
		if server.IP4 == ([4]byte{}) {
			ip := net.ParseIP(server.IP).To4()
			if ip == nil {
				continue
			}
			copy(server.IP4[:], ip)
			server.IP = ip.String()
		} else if server.IP == "" {
			server.IP = net.IP(server.IP4[:]).String()
		}
		if !isUsableIPv4Bytes(server.IP4) {
			continue
		}
		duplicate := false
		for _, existing := range out {
			if existing.Name == server.Name && existing.IP4 == server.IP4 {
				duplicate = true
				break
			}
		}
		if duplicate {
			continue
		}
		out = append(out, server)
	}
	return out
}

func appendAddressServers(servers []iterativeNameServer, nsName string, addrs []string) []iterativeNameServer {
	nsName = normalizeIterativeName(nsName)
	for _, ip := range addrs {
		servers = append(servers, iterativeNameServer{Name: nsName, IP: ip})
	}
	return servers
}

func limitIterativeServers(servers []iterativeNameServer, limit int) []iterativeNameServer {
	servers = dedupeIterativeServers(servers)
	if limit > 0 && len(servers) > limit {
		return servers[:limit]
	}
	return servers
}

func dedupeStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = normalizeIterativeName(value)
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}

func dedupeIPs(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		ip := net.ParseIP(strings.TrimSpace(value)).To4()
		if ip == nil {
			continue
		}
		normalized := ip.String()
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out
}

func cloneIterativeStack(stack map[string]struct{}) map[string]struct{} {
	clone := make(map[string]struct{}, len(stack))
	for key := range stack {
		clone[key] = struct{}{}
	}
	return clone
}

func minInt(a int, b int) int {
	if a < b {
		return a
	}
	return b
}

func observeIterativeFanoutMax(target *uint64, value uint64) {
	for {
		current := atomic.LoadUint64(target)
		if value <= current || atomic.CompareAndSwapUint64(target, current, value) {
			return
		}
	}
}

func isDNSTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func absDuration(value time.Duration) time.Duration {
	if value < 0 {
		return -value
	}
	return value
}

func buildIterativeRunReport(config *Config, resolver *iterativeResolver, startedAt time.Time, totalDomains int, savedCount int64, skippedCount int64, writeErrors int64, failed uint64) iterativeRunReport {
	finishedAt := time.Now()
	durationSeconds := finishedAt.Sub(startedAt).Seconds()
	snapshot := resolver.Snapshot(durationSeconds)
	unique := atomic.LoadUint64(&totalUniqueDomains)
	queries := snapshot.Queries

	report := iterativeRunReport{
		Version:         Version,
		BuildTime:       BuildTime,
		GitCommit:       GitCommit,
		StartedAt:       startedAt,
		FinishedAt:      finishedAt,
		DurationSeconds: durationSeconds,
		Iterative:       snapshot,
	}
	report.Config.ResolveMode = config.ResolveMode
	report.Config.Transport = "udp"
	if resolver.packetExchange != nil {
		report.Config.Transport = "af_xdp"
	}
	report.Config.CNAMEMode = resolver.cnameMode
	report.Config.Workers = config.IterativeWorkers
	report.Config.Timeout = config.IterativeTimeout.String()
	report.Config.MaxDepth = config.IterativeMaxDepth
	report.Config.QnameMinimize = config.IterativeQnameMinimize
	report.Config.AuthorityFanout = config.IterativeAuthorityFanout
	report.Config.HedgeDelay = config.IterativeHedgeDelay.String()
	report.Config.ZoneRTT = config.IterativeZoneRTT
	report.Config.ReferralImmediateServers = config.IterativeReferralImmediateServers
	report.Config.OutputEnabled = config.OutputFile != ""
	report.Config.OutputMode = config.OutputMode
	report.Config.XDPMode = config.XDPMode
	report.Config.XDPAttachMode = currentXDPAttachMode()

	report.Domains.Input = totalDomains
	report.Domains.Unique = unique
	report.Domains.Processed = atomic.LoadUint64(&totalDomainsProcessed)
	report.Domains.Successful = savedCount
	report.Domains.Failed = failed
	report.Domains.Skipped = skippedCount
	report.Domains.WriteErrors = writeErrors

	txBytes := atomic.LoadUint64(&senderSubmittedBytes)
	rxBytes := atomic.LoadUint64(&rxFrameBytesReceived)
	if txBytes+rxBytes == 0 {
		txBytes = snapshot.TxPayloadBytes
		rxBytes = snapshot.RxPayloadBytes
	}

	report.Throughput.TxMegabytesPerSecond = megabytesPerSecond(txBytes, durationSeconds)
	report.Throughput.RxMegabytesPerSecond = megabytesPerSecond(rxBytes, durationSeconds)
	report.Throughput.TotalMegabytesPerSecond = megabytesPerSecond(txBytes+rxBytes, durationSeconds)
	report.Throughput.TxGigabytesPerSecond = gigabytesPerSecond(txBytes, durationSeconds)
	report.Throughput.RxGigabytesPerSecond = gigabytesPerSecond(rxBytes, durationSeconds)
	report.Throughput.TotalGigabytesPerSecond = gigabytesPerSecond(txBytes+rxBytes, durationSeconds)
	report.Throughput.AnswersPerQuery = ratio(uint64(savedCount), queries)
	report.Throughput.QueriesPerDomain = ratio(queries, unique)

	dropMutex.RLock()
	bpfDrops := bpfDropCount
	dropMutex.RUnlock()
	report.AF_XDP.Enabled = report.Config.Transport == "af_xdp"
	report.AF_XDP.SubmittedPackets = atomic.LoadUint64(&senderSubmittedPackets)
	report.AF_XDP.TxFrameBytes = atomic.LoadUint64(&senderSubmittedBytes)
	report.AF_XDP.RxFrameBytes = atomic.LoadUint64(&rxFrameBytesReceived)
	report.AF_XDP.UsefulRxFrameBytes = atomic.LoadUint64(&usefulRxFrameBytes)
	report.AF_XDP.BPFRingbufDrops = bpfDrops
	report.AF_XDP.RingbufRecords = atomic.LoadUint64(&ringbufRecordsRead)
	report.AF_XDP.RingbufBytes = atomic.LoadUint64(&ringbufBytesRead)
	report.AF_XDP.DNSPayloadBytes = atomic.LoadUint64(&dnsPayloadBytesReceived)
	if report.AF_XDP.RingbufRecords > 0 {
		report.AF_XDP.AverageRingbufBytes = report.AF_XDP.RingbufBytes / report.AF_XDP.RingbufRecords
	}
	report.AF_XDP.MalformedRecords = atomic.LoadUint64(&ringbufMalformedRecords)
	report.AF_XDP.NameParseFailures = atomic.LoadUint64(&ringbufNameParseFailures)
	report.AF_XDP.DescriptorStarves = atomic.LoadUint64(&senderDescriptorStarves)
	report.AF_XDP.PartialSubmissions = atomic.LoadUint64(&senderPartialSubmissions)
	report.AF_XDP.PacketQueueHighMark = packetQueueHighWater.Load()
	report.TxBatch = txBatchMetricsSnapshot()
	report.Operations = performanceStatsSnapshot()

	return report
}

func writeIterativeMetricsFile(filename string, report iterativeRunReport) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("marshaling iterative metrics: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(filename, data, 0644); err != nil {
		return fmt.Errorf("writing metrics file %s: %w", filename, err)
	}
	return nil
}

func runAsyncIterativeResultWriter(config *Config) (chan<- iterativeWriterResult, func() (int64, int64, int64)) {
	if config.OutputMode != "names" {
		payloadChan, closePayloadWriter := runAsyncResultWriter(config)
		resultChan := make(chan iterativeWriterResult, 16384)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for result := range resultChan {
				payloadChan <- result.Payload
			}
		}()
		return resultChan, func() (int64, int64, int64) {
			close(resultChan)
			wg.Wait()
			return closePayloadWriter()
		}
	}

	if config.OutputFile == "" {
		resultChan := make(chan iterativeWriterResult)
		go func() {
			for range resultChan {
			}
		}()
		return resultChan, func() (int64, int64, int64) {
			close(resultChan)
			return 0, 0, 0
		}
	}

	resultChan := make(chan iterativeWriterResult, 16384)
	var savedCount, skippedCount atomic.Int64
	skipCodes := make(map[int]struct{}, len(config.CodesToSkip))
	for _, code := range config.CodesToSkip {
		skipCodes[code] = struct{}{}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		appLogger.Info("Async iterative names result writer started. Saving to %s...", config.OutputFile)
		file, err := os.Create(config.OutputFile)
		if err != nil {
			appLogger.Fatal("Error creating output file '%s': %v. Writer will not run.", config.OutputFile, err)
			return
		}
		defer file.Close()

		writer := bufio.NewWriterSize(file, 65536)
		defer writer.Flush()

		for result := range resultChan {
			if _, skip := skipCodes[result.Rcode]; skip {
				skippedCount.Add(1)
				continue
			}
			if result.Name == "" {
				continue
			}
			_, _ = writer.WriteString(result.Name)
			_, _ = writer.WriteString("\n")
			savedCount.Add(1)
		}
		appLogger.Success("Async iterative names result writer finished writing to file.")
	}()

	return resultChan, func() (int64, int64, int64) {
		close(resultChan)
		wg.Wait()
		appLogger.Info("Async iterative result writer has shut down.")
		return savedCount.Load(), skippedCount.Load(), 0
	}
}

func sendIterativeResultToWriter(ctx context.Context, writeChan chan<- iterativeWriterResult, result iterativeWriterResult) bool {
	select {
	case writeChan <- result:
		return true
	case <-ctx.Done():
		return false
	}
}

func iterativeOutputName(fallback string, msg *dns.Msg) string {
	if msg != nil && len(msg.Question) > 0 && msg.Question[0].Name != "" {
		return normalizeIterativeName(msg.Question[0].Name)
	}
	return normalizeIterativeName(fallback)
}

func renderIterativeSummary(config *Config, report iterativeRunReport) {
	if config.SummaryMode == "none" {
		return
	}
	status := "completed"
	if report.Domains.WriteErrors > 0 {
		status = "completed_with_write_errors"
	} else if report.Domains.Failed > 0 {
		status = "completed_with_dns_failures"
	}
	summary := compactRunSummary{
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
			"useful_rx_mbps": report.Throughput.RxMegabytesPerSecond,
			"answers_per_tx": report.Throughput.AnswersPerQuery,
		},
		Efficiency: map[string]any{
			"queries_per_domain":          report.Throughput.QueriesPerDomain,
			"cut_cache_hits":              report.Iterative.CutCacheHits,
			"cut_cache_misses":            report.Iterative.CutCacheMisses,
			"cut_coalesced":               report.Iterative.CutCoalesced,
			"addr_coalesced":              report.Iterative.AddrCoalesced,
			"addr_early_returns":          report.Iterative.AddrEarlyReturns,
			"addr_background_cut_updates": report.Iterative.AddrBackgroundCutUpdates,
			"fanout_average":              report.Iterative.FanoutAverage,
			"fanout_max":                  report.Iterative.FanoutMax,
			"glue_hits":                   report.Iterative.GlueHits,
			"glue_misses":                 report.Iterative.GlueMisses,
			"cname_stops":                 report.Iterative.CNAMEStops,
			"cname_chases":                report.Iterative.CNAMEChases,
			"truncated":                   report.Iterative.Truncated,
		},
		Drops: map[string]any{
			"timeouts":              report.Iterative.Timeouts,
			"query_errors":          report.Iterative.QueryErrors,
			"bpf_ringbuf":           report.AF_XDP.BPFRingbufDrops,
			"tx_descriptor_starves": report.AF_XDP.DescriptorStarves,
		},
		Adaptive: map[string]any{
			"enabled": false,
		},
		Bottleneck: "iterative-authority-latency",
		Recommendations: []string{
			"compare iterative mode against recursive mode on a warm cache before changing production defaults",
			"use higher -iterative-workers only if authoritative timeout and SERVFAIL rates stay low",
		},
	}
	if config.SummaryMode == "json" {
		data, err := json.Marshal(summary)
		if err != nil {
			fmt.Fprintf(os.Stderr, "failed to marshal summary: %v\n", err)
			return
		}
		fmt.Fprintf(os.Stdout, "%s\n", data)
		return
	}

	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, strings.Repeat("=", 60))
	fmt.Fprintln(os.Stderr, "PugDNS Iterative Scan Report")
	fmt.Fprintln(os.Stderr, strings.Repeat("=", 60))
	fmt.Fprintf(os.Stderr, "Status: %s\n", summary.Status)
	fmt.Fprintf(os.Stderr, "Runtime: %s | transport=%s/%s | cname=%s | queries/domain=%.2f\n",
		formatDurationSeconds(report.DurationSeconds),
		report.Config.Transport,
		report.Config.XDPAttachMode,
		report.Config.CNAMEMode,
		report.Throughput.QueriesPerDomain)
	fmt.Fprintf(os.Stderr, "Domains: input=%s unique=%s successful=%s failed=%s skipped=%s\n",
		formatNumber(int64(report.Domains.Input)),
		formatNumber(int64(report.Domains.Unique)),
		formatNumber(report.Domains.Successful),
		formatNumber(int64(report.Domains.Failed)),
		formatNumber(report.Domains.Skipped))
	fmt.Fprintf(os.Stderr, "Throughput: total=%.2f MB/s tx=%.2f MB/s rx=%.2f MB/s\n",
		report.Throughput.TotalMegabytesPerSecond,
		report.Throughput.TxMegabytesPerSecond,
		report.Throughput.RxMegabytesPerSecond)
	if report.AF_XDP.Enabled {
		fmt.Fprintf(os.Stderr, "AF_XDP: submitted=%s tx-bytes=%s rx-bytes=%s ringbuf=%s avg-record=%s bpf-drops=%s starves=%s\n",
			formatNumber(int64(report.AF_XDP.SubmittedPackets)),
			formatNumber(int64(report.AF_XDP.TxFrameBytes)),
			formatNumber(int64(report.AF_XDP.RxFrameBytes)),
			formatNumber(int64(report.AF_XDP.RingbufBytes)),
			formatNumber(int64(report.AF_XDP.AverageRingbufBytes)),
			formatNumber(int64(report.AF_XDP.BPFRingbufDrops)),
			formatNumber(int64(report.AF_XDP.DescriptorStarves)))
	}
	fmt.Fprintf(os.Stderr, "Iterative: queries=%s referrals=%s fanout=%.2f/%s cut-cache=%s/%s coalesced=%s/%s glue=%s/%s ns-early=%s bg-cut-updates=%s truncated=%s tcp=%s cname-stop/chase=%s/%s\n",
		formatNumber(int64(report.Iterative.Queries)),
		formatNumber(int64(report.Iterative.Referrals)),
		report.Iterative.FanoutAverage,
		formatNumber(int64(report.Iterative.FanoutMax)),
		formatNumber(int64(report.Iterative.CutCacheHits)),
		formatNumber(int64(report.Iterative.CutCacheMisses)),
		formatNumber(int64(report.Iterative.CutCoalesced)),
		formatNumber(int64(report.Iterative.AddrCoalesced)),
		formatNumber(int64(report.Iterative.GlueHits)),
		formatNumber(int64(report.Iterative.GlueMisses)),
		formatNumber(int64(report.Iterative.AddrEarlyReturns)),
		formatNumber(int64(report.Iterative.AddrBackgroundCutUpdates)),
		formatNumber(int64(report.Iterative.Truncated)),
		formatNumber(int64(report.Iterative.TCPFallbacks)),
		formatNumber(int64(report.Iterative.CNAMEStops)),
		formatNumber(int64(report.Iterative.CNAMEChases)))
	fmt.Fprintf(os.Stderr, "Errors: timeouts=%s query-errors=%s servfail=%s refused=%s\n",
		formatNumber(int64(report.Iterative.Timeouts)),
		formatNumber(int64(report.Iterative.QueryErrors)),
		formatNumber(int64(report.Iterative.SERVFAIL)),
		formatNumber(int64(report.Iterative.REFUSED)))
	fmt.Fprintln(os.Stderr, strings.Repeat("=", 60))
}

func runIterativeScan(config *Config, source domainSource, totalDomains int) error {
	startedAt := time.Now()
	warnIfWillTruncate(config.OutputFile, "Output")
	warnIfWillTruncate(config.MetricsFile, "Metrics")

	atomic.StoreUint64(&totalUniqueDomains, 0)
	atomic.StoreUint64(&totalDomainsProcessed, 0)
	atomic.StoreUint64(&respondedDomainsCount, 0)

	resolver := newIterativeResolver(config)
	writeChan, closeWriter := runAsyncIterativeResultWriter(config)
	resolveTimeout := iterativeDomainTimeout(config)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	resolver.backgroundCtx = ctx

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

	savedCount, skippedCount, writeErrors := closeWriter()
	if feedErr != nil {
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

func feedIterativeJobs(ctx context.Context, source domainSource, jobs chan<- string) error {
	sourceChan := make(chan string, 8192)
	go source.stream(sourceChan)
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case domain, ok := <-sourceChan:
			if !ok {
				return nil
			}
			select {
			case jobs <- domain:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

func iterativeProgressLogger(ctx context.Context, done <-chan struct{}, config *Config, resolver *iterativeResolver, startedAt time.Time, totalDomains int) {
	interval, err := time.ParseDuration(config.StatsInterval)
	if err != nil || interval <= 0 {
		interval = 500 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-ticker.C:
			processed := atomic.LoadUint64(&totalDomainsProcessed)
			successful := atomic.LoadUint64(&respondedDomainsCount)
			duration := time.Since(startedAt).Seconds()
			snapshot := resolver.Snapshot(duration)
			networkMBps := snapshot.TotalMBps
			frameBytes := atomic.LoadUint64(&senderSubmittedBytes) + atomic.LoadUint64(&rxFrameBytesReceived)
			if frameBytes > 0 {
				networkMBps = megabytesPerSecond(frameBytes, duration)
			}
			percentDone := 0.0
			if totalDomains > 0 {
				percentDone = math.Min(100, float64(processed)/float64(totalDomains)*100)
			}
			appLogger.Info("iterative %.1f%% processed=%s ok=%s queries=%s q/domain=%.2f net=%.2fMB/s cache=%s/%s",
				percentDone,
				formatNumber(int64(processed)),
				formatNumber(int64(successful)),
				formatNumber(int64(snapshot.Queries)),
				ratio(snapshot.Queries, maxUint64(atomic.LoadUint64(&totalUniqueDomains), 1)),
				networkMBps,
				formatNumber(int64(snapshot.CutCacheHits)),
				formatNumber(int64(snapshot.CutCacheMisses)))
		}
	}
}

func maxUint64(a uint64, b uint64) uint64 {
	if a > b {
		return a
	}
	return b
}
