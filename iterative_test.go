package main

import (
	"context"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestExtractReferralChoosesDeepestDelegationAndGlue(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("www.example.com.", dns.TypeA)
	msg.Ns = []dns.RR{
		&dns.NS{Hdr: dns.RR_Header{Name: "com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 86400}, Ns: "a.gtld-servers.net."},
		&dns.NS{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 3600}, Ns: "ns1.example.com."},
		&dns.NS{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 1800}, Ns: "ns2.example.com."},
	}
	msg.Extra = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "ns1.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1800}, A: mustParseIPv4(t, "203.0.113.10")},
		&dns.A{Hdr: dns.RR_Header{Name: "ns2.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1800}, A: mustParseIPv4(t, "198.51.100.20")},
	}

	referral, ok := extractReferral(msg, "www.example.com.", "com.")
	if !ok {
		t.Fatal("expected referral")
	}
	if referral.Zone != "example.com." {
		t.Fatalf("unexpected zone: %s", referral.Zone)
	}
	if referral.TTL != 1800 {
		t.Fatalf("unexpected min TTL: %d", referral.TTL)
	}
	if len(referral.Names) != 2 {
		t.Fatalf("unexpected names: %#v", referral.Names)
	}

	servers := extractGlueServers(msg, referral, "com.")
	if len(servers) != 2 {
		t.Fatalf("unexpected glue servers: %#v", servers)
	}
}

func TestMergeIterativeAnswerPreservesOriginalQuestionAndCNAMEChain(t *testing.T) {
	cname := &dns.CNAME{
		Hdr:    dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300},
		Target: "edge.example.net.",
	}
	msg := new(dns.Msg)
	msg.SetQuestion("edge.example.net.", dns.TypeA)
	msg.Response = true
	msg.Answer = []dns.RR{
		&dns.A{Hdr: dns.RR_Header{Name: "edge.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: mustParseIPv4(t, "203.0.113.50")},
	}

	merged := mergeIterativeAnswer("www.example.com.", dns.TypeA, []dns.RR{cname}, msg)
	if got := merged.Question[0].Name; got != "www.example.com." {
		t.Fatalf("unexpected question name: %s", got)
	}
	if len(merged.Answer) != 2 {
		t.Fatalf("unexpected answer count: %d", len(merged.Answer))
	}
	if _, ok := merged.Answer[0].(*dns.CNAME); !ok {
		t.Fatalf("expected first answer to be CNAME, got %T", merged.Answer[0])
	}
}

func TestIterativeClosestCachedCutUsesDeepestLiveCut(t *testing.T) {
	config := DefaultConfig()
	config.IterativeAuthorityFanout = 0
	resolver := newIterativeResolver(config)
	resolver.cacheCut(iterativeZoneCut{
		Name:    "com.",
		Servers: []iterativeNameServer{{Name: "a.gtld-servers.net.", IP: "192.5.6.30"}},
		Expires: time.Now().Add(time.Hour),
	})
	resolver.cacheCut(iterativeZoneCut{
		Name:    "example.com.",
		Servers: []iterativeNameServer{{Name: "ns1.example.com.", IP: "203.0.113.10"}},
		Expires: time.Now().Add(time.Hour),
	})

	cut := resolver.closestCachedCut("www.example.com.")
	if cut.Name != "example.com." {
		t.Fatalf("unexpected cut: %s", cut.Name)
	}
}

func TestIterativeCNAMEStopDoesNotChaseByDefault(t *testing.T) {
	resolver := newIterativeResolver(DefaultConfig())
	resolver.packetExchange = &fakeIterativeExchange{
		handler: func(qname string, qtype uint16) (*dns.Msg, error) {
			msg := authoritativeResponse(qname, qtype)
			msg.Answer = []dns.RR{
				&dns.CNAME{
					Hdr: dns.RR_Header{
						Name:   "www.example.com.",
						Rrtype: dns.TypeCNAME,
						Class:  dns.ClassINET,
						Ttl:    300,
					},
					Target: "edge.example.net.",
				},
			}
			return msg, nil
		},
	}
	resolver.cacheCut(iterativeZoneCut{
		Name:    "example.com.",
		Servers: []iterativeNameServer{{Name: "ns1.example.com.", IP: "203.0.113.10"}},
		Expires: time.Now().Add(time.Hour),
	})

	msg, err := resolver.Resolve(context.Background(), "www.example.com.", dns.TypeA)
	if err != nil {
		t.Fatalf("resolve failed: %v", err)
	}
	if got := resolver.packetExchange.(*fakeIterativeExchange).Total(); got != 1 {
		t.Fatalf("expected one authority query, got %d", got)
	}
	if len(msg.Answer) != 1 {
		t.Fatalf("unexpected answer count: %d", len(msg.Answer))
	}
	if _, ok := msg.Answer[0].(*dns.CNAME); !ok {
		t.Fatalf("expected CNAME answer, got %T", msg.Answer[0])
	}
	if got := resolver.Snapshot(1).CNAMEStops; got != 1 {
		t.Fatalf("expected one stopped CNAME, got %d", got)
	}
	if got := resolver.Snapshot(1).CNAMEChases; got != 0 {
		t.Fatalf("expected no CNAME chases, got %d", got)
	}
}

func TestIterativeCNAMEChaseModeFollowsTarget(t *testing.T) {
	config := DefaultConfig()
	config.IterativeCNAMEMode = "chase"
	resolver := newIterativeResolver(config)
	resolver.packetExchange = &fakeIterativeExchange{
		handler: func(qname string, qtype uint16) (*dns.Msg, error) {
			msg := authoritativeResponse(qname, qtype)
			switch normalizeIterativeName(qname) {
			case "www.example.com.":
				msg.Answer = []dns.RR{
					&dns.CNAME{
						Hdr: dns.RR_Header{
							Name:   "www.example.com.",
							Rrtype: dns.TypeCNAME,
							Class:  dns.ClassINET,
							Ttl:    300,
						},
						Target: "edge.example.net.",
					},
				}
			case "edge.example.net.":
				msg.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{
							Name:   "edge.example.net.",
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    60,
						},
						A: mustParseIPv4(t, "198.51.100.50"),
					},
				}
			default:
				return nil, fmt.Errorf("unexpected query %s/%d", qname, qtype)
			}
			return msg, nil
		},
	}
	resolver.cacheCut(iterativeZoneCut{
		Name:    "example.com.",
		Servers: []iterativeNameServer{{Name: "ns1.example.com.", IP: "203.0.113.10"}},
		Expires: time.Now().Add(time.Hour),
	})
	resolver.cacheCut(iterativeZoneCut{
		Name:    "example.net.",
		Servers: []iterativeNameServer{{Name: "ns1.example.net.", IP: "198.51.100.10"}},
		Expires: time.Now().Add(time.Hour),
	})

	msg, err := resolver.Resolve(context.Background(), "www.example.com.", dns.TypeA)
	if err != nil {
		t.Fatalf("resolve failed: %v", err)
	}
	if got := resolver.packetExchange.(*fakeIterativeExchange).Total(); got != 2 {
		t.Fatalf("expected CNAME and target authority queries, got %d", got)
	}
	if len(msg.Answer) != 2 {
		t.Fatalf("unexpected answer count: %d", len(msg.Answer))
	}
	if _, ok := msg.Answer[0].(*dns.CNAME); !ok {
		t.Fatalf("expected first answer to be CNAME, got %T", msg.Answer[0])
	}
	if _, ok := msg.Answer[1].(*dns.A); !ok {
		t.Fatalf("expected second answer to be A, got %T", msg.Answer[1])
	}
	if got := resolver.Snapshot(1).CNAMEChases; got != 1 {
		t.Fatalf("expected one CNAME chase, got %d", got)
	}
}

func TestCoalescableDelegationZoneOnlySharesRootAndTLDWork(t *testing.T) {
	tests := []struct {
		qname   string
		cut     string
		zone    string
		wantOK  bool
		message string
	}{
		{"www.example.com.", ".", "com.", true, "root should share TLD cut discovery"},
		{"www.example.com.", "com.", "example.com.", true, "TLD should share zone cut discovery"},
		{"www.example.com.", "example.com.", "", false, "authority work must stay per-name"},
		{"www.customer.ne.jp.", "ne.jp.", "", false, "two-label public suffix coalescing was measured slower on the 500K corpus"},
		{"api.www.service.example.com.", "service.example.com.", "", false, "deep authority cuts should not add speculative delegation work"},
	}

	for _, test := range tests {
		zone, ok := coalescableDelegationZone(test.qname, test.cut)
		if ok != test.wantOK || zone != test.zone {
			t.Fatalf("%s: got zone=%q ok=%v", test.message, zone, ok)
		}
	}
}

func TestIterativeDelegationCutSingleflightCoalescesConcurrentRootLookups(t *testing.T) {
	config := DefaultConfig()
	config.IterativeAuthorityFanout = 0
	resolver := newIterativeResolver(config)
	resolver.packetExchange = &fakeIterativeExchange{
		delay: 20 * time.Millisecond,
		handler: func(qname string, qtype uint16) (*dns.Msg, error) {
			msg := new(dns.Msg)
			msg.SetQuestion(qname, qtype)
			msg.Response = true
			msg.Rcode = dns.RcodeSuccess
			msg.Ns = []dns.RR{
				&dns.NS{
					Hdr: dns.RR_Header{Name: "com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 86400},
					Ns:  "a.gtld-servers.net.",
				},
			}
			msg.Extra = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{
						Name:   "a.gtld-servers.net.",
						Rrtype: dns.TypeA,
						Class:  dns.ClassINET,
						Ttl:    86400,
					},
					A: mustParseIPv4(t, "192.5.6.30"),
				},
			}
			return msg, nil
		},
	}

	rootCut := resolver.closestCachedCut("www.example.com.")
	const goroutines = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			qname := fmt.Sprintf("www%d.example.com.", i)
			cut, ok, err := resolver.resolveDelegationCutCoalesced(
				context.Background(),
				rootCut,
				qname,
				dns.TypeA,
				"com.",
				0,
				make(map[string]struct{}),
			)
			if err != nil {
				errs <- err
				return
			}
			if !ok || cut.Name != "com." {
				errs <- fmt.Errorf("unexpected cut: ok=%v cut=%s", ok, cut.Name)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}

	fake := resolver.packetExchange.(*fakeIterativeExchange)
	if got := fake.Total(); got != len(rootHintsIPv4) {
		t.Fatalf("expected one shared root fanout, got %d queries", got)
	}
	if got := resolver.Snapshot(1).CutCoalesced; got == 0 {
		t.Fatal("expected coalesced cut waiters to be recorded")
	}
}

func TestIterativeAddressCoalescingAvoidsRecursiveSelfWait(t *testing.T) {
	resolver := newIterativeResolver(DefaultConfig())
	fake := &fakeIterativeExchange{
		handler: func(qname string, qtype uint16) (*dns.Msg, error) {
			return nil, fmt.Errorf("unexpected query %s/%d", qname, qtype)
		},
	}
	resolver.packetExchange = fake

	stack := map[string]struct{}{
		iterativeStackKey("ns1.example.com.", dns.TypeA): {},
	}
	addrs := resolver.resolveNameServerAddressCoalesced(
		context.Background(),
		"ns1.example.com.",
		0,
		stack,
	)
	if len(addrs) != 0 {
		t.Fatalf("expected recursive self address lookup to return no addresses, got %#v", addrs)
	}
	if got := fake.Total(); got != 0 {
		t.Fatalf("expected no network query for recursive self address lookup, got %d", got)
	}
}

func TestIterativeAuthorityFanoutUsesFastParallelWinner(t *testing.T) {
	config := DefaultConfig()
	config.IterativeTimeout = 500 * time.Millisecond
	resolver := newIterativeResolver(config)
	resolver.packetExchange = &fakeIterativeExchange{
		serverHandler: func(ctx context.Context, server iterativeNameServer, qname string, qtype uint16) (*dns.Msg, error) {
			if server.IP == "203.0.113.10" {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(150 * time.Millisecond):
				}
			}
			msg := authoritativeResponse(qname, qtype)
			msg.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: normalizeIterativeName(qname), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   mustParseIPv4(t, "198.51.100.42"),
				},
			}
			return msg, nil
		},
	}
	cut := iterativeZoneCut{
		Name: "example.com.",
		Servers: []iterativeNameServer{
			{Name: "ns1.example.com.", IP: "203.0.113.10"},
			{Name: "ns2.example.com.", IP: "198.51.100.10"},
		},
		Expires: time.Now().Add(time.Hour),
	}

	startedAt := time.Now()
	msg, err := resolver.queryZoneCut(context.Background(), cut, "www.example.com.", dns.TypeA)
	if err != nil {
		t.Fatalf("query failed: %v", err)
	}
	if elapsed := time.Since(startedAt); elapsed >= 120*time.Millisecond {
		t.Fatalf("hedged authority query took too long: %s", elapsed)
	}
	if !hasAnswerType(msg, "www.example.com.", dns.TypeA) {
		t.Fatalf("expected A answer from hedged winner: %#v", msg.Answer)
	}
	snapshot := resolver.Snapshot(1)
	if snapshot.AuthorityHedges == 0 {
		t.Fatal("expected authority hedge metric to be recorded")
	}
	if snapshot.AuthorityWins == 0 {
		t.Fatal("expected hedged authority winner metric to be recorded")
	}
	if snapshot.QueryErrors != 0 {
		t.Fatalf("canceled losing hedge should not count as query error, got %d", snapshot.QueryErrors)
	}
}

func TestIterativeAuthorityFanoutLaunchesEveryKnownServerImmediately(t *testing.T) {
	config := DefaultConfig()
	config.IterativeTimeout = 500 * time.Millisecond
	config.IterativeAuthorityFanout = 0
	resolver := newIterativeResolver(config)
	resolver.packetExchange = &fakeIterativeExchange{
		serverHandler: func(ctx context.Context, server iterativeNameServer, qname string, qtype uint16) (*dns.Msg, error) {
			if server.IP == "203.0.113.10" {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(150 * time.Millisecond):
				}
			}
			msg := authoritativeResponse(qname, qtype)
			msg.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: normalizeIterativeName(qname), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   mustParseIPv4(t, "198.51.100.42"),
				},
			}
			return msg, nil
		},
	}
	cut := iterativeZoneCut{
		Name: "example.com.",
		Servers: []iterativeNameServer{
			{Name: "ns1.example.com.", IP: "203.0.113.10"},
			{Name: "ns2.example.com.", IP: "198.51.100.10"},
			{Name: "ns3.example.com.", IP: "198.51.100.11"},
			{Name: "ns4.example.com.", IP: "198.51.100.12"},
		},
		Expires: time.Now().Add(time.Hour),
	}

	if _, err := resolver.queryZoneCut(context.Background(), cut, "www.example.com.", dns.TypeA); err != nil {
		t.Fatalf("query failed: %v", err)
	}
	fake := resolver.packetExchange.(*fakeIterativeExchange)
	if got := fake.Total(); got != len(cut.Servers) {
		t.Fatalf("expected all authorities to be queried immediately, got %d", got)
	}
	snapshot := resolver.Snapshot(1)
	if got := snapshot.AuthorityHedges; got != uint64(len(cut.Servers)-1) {
		t.Fatalf("expected fanout metric for every secondary authority, got %d", got)
	}
}

func TestIterativeAuthorityFanoutHonorsConfiguredLimit(t *testing.T) {
	config := DefaultConfig()
	config.IterativeTimeout = 500 * time.Millisecond
	config.IterativeAuthorityFanout = 2
	resolver := newIterativeResolver(config)
	resolver.packetExchange = &fakeIterativeExchange{
		serverHandler: func(ctx context.Context, server iterativeNameServer, qname string, qtype uint16) (*dns.Msg, error) {
			msg := authoritativeResponse(qname, qtype)
			msg.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: normalizeIterativeName(qname), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   mustParseIPv4(t, "198.51.100.42"),
				},
			}
			return msg, nil
		},
	}
	cut := iterativeZoneCut{
		Name: "example.com.",
		Servers: []iterativeNameServer{
			{Name: "ns1.example.com.", IP: "198.51.100.10"},
			{Name: "ns2.example.com.", IP: "198.51.100.11"},
			{Name: "ns3.example.com.", IP: "198.51.100.12"},
			{Name: "ns4.example.com.", IP: "198.51.100.13"},
		},
		Expires: time.Now().Add(time.Hour),
	}

	if _, err := resolver.queryZoneCut(context.Background(), cut, "www.example.com.", dns.TypeA); err != nil {
		t.Fatalf("query failed: %v", err)
	}
	fake := resolver.packetExchange.(*fakeIterativeExchange)
	if got := fake.Total(); got != config.IterativeAuthorityFanout {
		t.Fatalf("expected fanout cap to query %d authorities, got %d", config.IterativeAuthorityFanout, got)
	}
	snapshot := resolver.Snapshot(1)
	if got := snapshot.AuthorityHedges; got != uint64(config.IterativeAuthorityFanout-1) {
		t.Fatalf("expected hedge metric for capped secondary authorities, got %d", got)
	}
}

func TestIterativeNoGlueAddressResolutionRunsSmallParallelRace(t *testing.T) {
	config := DefaultConfig()
	config.IterativeTimeout = 500 * time.Millisecond
	resolver := newIterativeResolver(config)
	resolver.packetExchange = &fakeIterativeExchange{
		serverHandler: func(ctx context.Context, server iterativeNameServer, qname string, qtype uint16) (*dns.Msg, error) {
			normalized := normalizeIterativeName(qname)
			if normalized == "ns1.example.net." {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(150 * time.Millisecond):
				}
			}
			if normalized != "ns2.example.net." {
				return nil, fmt.Errorf("unexpected address lookup %s/%d via %s", qname, qtype, server.IP)
			}
			msg := authoritativeResponse(qname, qtype)
			msg.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: normalized, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   mustParseIPv4(t, "198.51.100.53"),
				},
			}
			return msg, nil
		},
	}
	resolver.cacheCut(iterativeZoneCut{
		Name:    "example.net.",
		Servers: []iterativeNameServer{{Name: "ns.example.net.", IP: "198.51.100.10"}},
		Expires: time.Now().Add(time.Hour),
	})
	referral := iterativeReferral{
		Zone:  "example.com.",
		Names: []string{"ns1.example.net.", "ns2.example.net."},
		TTL:   300,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startedAt := time.Now()
	servers := resolver.resolveNameServerAddresses(ctx, referral, 0, make(map[string]struct{}))
	if elapsed := time.Since(startedAt); elapsed >= 250*time.Millisecond {
		t.Fatalf("parallel no-glue resolution took too long: %s", elapsed)
	}
	if len(servers) != 1 || servers[0].Name != "ns2.example.net." || servers[0].IP != "198.51.100.53" {
		t.Fatalf("unexpected resolved servers: %#v", servers)
	}
}

func TestIterativeNoGlueAddressResolutionReturnsAfterImmediateSet(t *testing.T) {
	config := DefaultConfig()
	config.IterativeTimeout = 500 * time.Millisecond
	config.IterativeReferralImmediateServers = 2
	resolver := newIterativeResolver(config)
	resolver.packetExchange = &fakeIterativeExchange{
		serverHandler: func(ctx context.Context, server iterativeNameServer, qname string, qtype uint16) (*dns.Msg, error) {
			normalized := normalizeIterativeName(qname)
			if normalized == "ns3.example.net." {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(350 * time.Millisecond):
				}
			}
			if normalized != "ns1.example.net." && normalized != "ns2.example.net." && normalized != "ns3.example.net." {
				return nil, fmt.Errorf("unexpected address lookup %s/%d via %s", qname, qtype, server.IP)
			}
			msg := authoritativeResponse(qname, qtype)
			lastOctet := byte(51)
			if normalized == "ns2.example.net." {
				lastOctet = 52
			}
			if normalized == "ns3.example.net." {
				lastOctet = 53
			}
			msg.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: normalized, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(198, 51, 100, lastOctet),
				},
			}
			return msg, nil
		},
	}
	resolver.cacheCut(iterativeZoneCut{
		Name:    "example.net.",
		Servers: []iterativeNameServer{{Name: "ns.example.net.", IP: "198.51.100.10"}},
		Expires: time.Now().Add(time.Hour),
	})
	referral := iterativeReferral{
		Zone:  "example.com.",
		Names: []string{"ns1.example.net.", "ns2.example.net.", "ns3.example.net."},
		TTL:   300,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	startedAt := time.Now()
	servers := resolver.resolveNameServerAddresses(ctx, referral, 0, make(map[string]struct{}))
	if elapsed := time.Since(startedAt); elapsed >= 150*time.Millisecond {
		t.Fatalf("early no-glue resolution waited for the slow authority: %s", elapsed)
	}
	if len(servers) != config.IterativeReferralImmediateServers {
		t.Fatalf("expected immediate authority set size %d, got %#v", config.IterativeReferralImmediateServers, servers)
	}
	if got := resolver.Snapshot(1).AddrEarlyReturns; got != 1 {
		t.Fatalf("expected one early return, got %d", got)
	}
}

func TestIterativeXDPResponseRouterDispatchesExactQuery(t *testing.T) {
	router := newIterativeXDPResponseRouter()
	key := iterativeXDPResponseKey{
		serverIP: [4]byte{198, 41, 0, 4},
		dstPort:  53000,
		dnsID:    0x1234,
	}
	ch, ok := router.register(key)
	if !ok {
		t.Fatal("register failed")
	}
	if router.dispatch(iterativeXDPResponseKey{
		serverIP: key.serverIP,
		dstPort:  key.dstPort,
		dnsID:    key.dnsID + 1,
	}, []byte{1}) {
		t.Fatal("dispatch matched wrong DNS ID")
	}
	payload := []byte{2}
	if !router.dispatch(key, payload) {
		t.Fatal("dispatch did not match exact key")
	}
	payload[0] = 9
	if got := <-ch; len(got.payload) != 1 || got.payload[0] != 2 || got.index != 0 {
		t.Fatalf("unexpected payload: %v", got.payload)
	}
	if router.dispatch(key, []byte{3}) {
		t.Fatal("dispatch matched after waiter was consumed")
	}
}

func TestIterativeXDPResponseRouterDispatchesSharedFanoutChannel(t *testing.T) {
	router := newIterativeXDPResponseRouter()
	ch := make(chan iterativeXDPResponse, 2)
	first := iterativeXDPResponseKey{
		serverIP: [4]byte{192, 5, 6, 30},
		dstPort:  53001,
		dnsID:    0x1001,
	}
	second := iterativeXDPResponseKey{
		serverIP: [4]byte{192, 5, 6, 31},
		dstPort:  53002,
		dnsID:    0x1002,
	}
	if !router.registerTarget(first, ch, 3) {
		t.Fatal("first shared registration failed")
	}
	if !router.registerTarget(second, ch, 7) {
		t.Fatal("second shared registration failed")
	}
	if !router.dispatch(second, []byte{2}) {
		t.Fatal("second shared dispatch failed")
	}
	if !router.dispatch(first, []byte{1}) {
		t.Fatal("first shared dispatch failed")
	}
	gotSecond := <-ch
	gotFirst := <-ch
	if gotSecond.index != 7 || gotSecond.payload[0] != 2 {
		t.Fatalf("unexpected second shared response: %#v", gotSecond)
	}
	if gotFirst.index != 3 || gotFirst.payload[0] != 1 {
		t.Fatalf("unexpected first shared response: %#v", gotFirst)
	}
}

type fakeIterativeExchange struct {
	mu            sync.Mutex
	counts        map[string]int
	delay         time.Duration
	handler       func(qname string, qtype uint16) (*dns.Msg, error)
	serverHandler func(ctx context.Context, server iterativeNameServer, qname string, qtype uint16) (*dns.Msg, error)
}

func (f *fakeIterativeExchange) Exchange(ctx context.Context, server iterativeNameServer, qname string, qtype uint16, timeout time.Duration) (*dns.Msg, iterativeExchangeStats, error) {
	return f.ExchangeWithSent(ctx, server, qname, qtype, timeout, nil)
}

func (f *fakeIterativeExchange) ExchangeWithSent(ctx context.Context, server iterativeNameServer, qname string, qtype uint16, timeout time.Duration, onSent func(iterativeExchangeStats)) (*dns.Msg, iterativeExchangeStats, error) {
	key := fmt.Sprintf("%s/%d", normalizeIterativeName(qname), qtype)
	f.mu.Lock()
	if f.counts == nil {
		f.counts = make(map[string]int)
	}
	f.counts[key]++
	f.mu.Unlock()
	if onSent != nil {
		onSent(iterativeExchangeStats{Sent: true, TxPayloadBytes: 32})
	}

	if f.delay > 0 {
		timer := time.NewTimer(f.delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, iterativeExchangeStats{Sent: true, Timeout: true}, ctx.Err()
		case <-timer.C:
		}
	}

	var msg *dns.Msg
	var err error
	if f.serverHandler != nil {
		msg, err = f.serverHandler(ctx, server, qname, qtype)
	} else {
		msg, err = f.handler(qname, qtype)
	}
	if err != nil {
		return nil, iterativeExchangeStats{Sent: true}, err
	}
	return msg, iterativeExchangeStats{
		Sent:           true,
		TxPayloadBytes: 32,
		RxPayloadBytes: 96,
		RTT:            time.Millisecond,
	}, nil
}

func (f *fakeIterativeExchange) Total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	total := 0
	for _, count := range f.counts {
		total += count
	}
	return total
}

func authoritativeResponse(qname string, qtype uint16) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(normalizeIterativeName(qname), qtype)
	msg.Response = true
	msg.Authoritative = true
	msg.Rcode = dns.RcodeSuccess
	return msg
}

func mustParseIPv4(t *testing.T, value string) net.IP {
	t.Helper()
	ip := net.ParseIP(value).To4()
	if ip == nil {
		t.Fatalf("invalid IPv4 test fixture: %s", value)
	}
	return ip
}
