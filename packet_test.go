package main

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/exp/rand"
)

func TestPrepareSinglePacketBuildsValidDNSQuery(t *testing.T) {
	template, err := createPacketTemplate(
		net.ParseIP("192.0.2.10"),
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		DefaultConfig(),
	)
	if err != nil {
		t.Fatalf("create template: %v", err)
	}

	packet, err := prepareSinglePacket(
		template,
		"www.example.com.",
		[4]byte{198, 51, 100, 53},
		rand.New(rand.NewSource(1)),
	)
	if err != nil {
		t.Fatalf("prepare packet: %v", err)
	}

	if len(packet) <= 42 {
		t.Fatalf("packet too short: %d", len(packet))
	}

	ipHeader := packet[14:34]
	udpHeader := packet[34:42]
	dnsPayload := packet[42:]

	if got := binary.BigEndian.Uint16(ipHeader[2:4]); got != uint16(len(packet)-14) {
		t.Fatalf("unexpected IPv4 total length: got %d want %d", got, len(packet)-14)
	}
	if got := binary.BigEndian.Uint16(udpHeader[4:6]); got != uint16(len(packet)-34) {
		t.Fatalf("unexpected UDP length: got %d want %d", got, len(packet)-34)
	}
	if got := checksum(ipHeader); got != 0 {
		t.Fatalf("invalid IPv4 checksum result: %#x", got)
	}
	if got := udpChecksumResidue(ipHeader, packet[34:], binary.BigEndian.Uint16(udpHeader[4:6])); got != 0 {
		t.Fatalf("invalid UDP checksum result: %#x", got)
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(dnsPayload); err != nil {
		t.Fatalf("unpack DNS payload: %v", err)
	}
	if len(msg.Question) != 1 {
		t.Fatalf("unexpected question count: %d", len(msg.Question))
	}
	if got := msg.Question[0].Name; got != "www.example.com." {
		t.Fatalf("unexpected question name: %q", got)
	}
	if msg.Question[0].Qtype != dns.TypeA {
		t.Fatalf("unexpected question type: %d", msg.Question[0].Qtype)
	}
	if opt := msg.IsEdns0(); opt == nil || opt.UDPSize() != 4096 {
		t.Fatalf("missing EDNS0 4096-byte UDP size")
	}
}

func TestPrepareIterativePacketUsesNonRecursiveQuery(t *testing.T) {
	template, err := createPacketTemplate(
		net.ParseIP("192.0.2.10"),
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x02},
		DefaultConfig(),
	)
	if err != nil {
		t.Fatalf("create template: %v", err)
	}

	payload, err := buildDNSQueryPayload("com.", dns.TypeNS, 0x1234, false, iterativeXDPUdpSize)
	if err != nil {
		t.Fatalf("build payload: %v", err)
	}
	packet := preparePacketWithDNSPayload(
		template,
		payload,
		[4]byte{198, 41, 0, 4},
		53000,
		0x4567,
	)

	ipHeader := packet[14:34]
	udpHeader := packet[34:42]
	dnsPayload := packet[42:]

	if got := binary.BigEndian.Uint16(udpHeader[0:2]); got != 53000 {
		t.Fatalf("unexpected source port: got %d", got)
	}
	if got := binary.BigEndian.Uint16(ipHeader[4:6]); got != 0x4567 {
		t.Fatalf("unexpected IP ID: %#x", got)
	}
	if got := queryPacketDNSID(packet); got != 0x1234 {
		t.Fatalf("unexpected DNS ID: %#x", got)
	}

	msg := new(dns.Msg)
	if err := msg.Unpack(dnsPayload); err != nil {
		t.Fatalf("unpack DNS payload: %v", err)
	}
	if msg.RecursionDesired {
		t.Fatalf("iterative query unexpectedly had RD set")
	}
	if !msg.CheckingDisabled {
		t.Fatalf("iterative query should set CD")
	}
	if len(msg.Question) != 1 || msg.Question[0].Qtype != dns.TypeNS || msg.Question[0].Name != "com." {
		t.Fatalf("unexpected question: %+v", msg.Question)
	}
	if opt := msg.IsEdns0(); opt == nil || opt.UDPSize() != iterativeXDPUdpSize {
		t.Fatalf("unexpected EDNS0 payload size")
	}
}

func udpChecksumResidue(ipHeader, udpPacket []byte, udpLen uint16) uint16 {
	sum := uint32(0)
	sum = addChecksumBytes(sum, ipHeader[12:20])
	sum += uint32(17)
	sum += uint32(udpLen)
	sum = addChecksumBytes(sum, udpPacket)
	return checksumFromSum(sum)
}

func TestWriteDNSNameRejectsInvalidLabels(t *testing.T) {
	buf := make([]byte, 300)
	if next, err := writeDNSName(buf, 0, "."); err != nil || next != 1 || buf[0] != 0 {
		t.Fatalf("root name encoding failed: next=%d err=%v", next, err)
	}
	if _, err := writeDNSName(buf, 0, "bad..example."); err == nil {
		t.Fatal("expected empty-label error")
	}
	if _, err := writeDNSName(buf, 0, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example."); err == nil {
		t.Fatal("expected long-label error")
	}
}

func TestTxBatchControllerAdaptsWithinRingBounds(t *testing.T) {
	config := DefaultConfig()
	config.TxBatchAdaptive = true
	config.TxBatchMin = 16
	config.TxBatchStart = 256
	config.TxBatchMax = 0

	controller := newTxBatchController(config, 2048)
	if controller.target != 256 {
		t.Fatalf("unexpected start target: got %d want 256", controller.target)
	}
	if controller.max != 1024 {
		t.Fatalf("unexpected max target: got %d want 1024", controller.max)
	}

	if got := controller.DesiredBatch(3000, 2048); got != 256 {
		t.Fatalf("unexpected desired batch: got %d want 256", got)
	}

	controller.Observe(256, 256, 256, 1600, 1000, 2000)
	if controller.target <= 256 {
		t.Fatalf("expected healthy ring to increase target, got %d", controller.target)
	}

	increased := controller.target
	controller.Observe(increased, increased, increased/2, 1600, 1000, 2000)
	if controller.target >= increased {
		t.Fatalf("expected partial submission to decrease target, got %d from %d", controller.target, increased)
	}
	if controller.target < controller.min || controller.target > controller.max {
		t.Fatalf("target escaped bounds: %d not in [%d,%d]", controller.target, controller.min, controller.max)
	}
}

func TestResolverRetryTimeoutUsesVarianceBound(t *testing.T) {
	config := DefaultConfig()
	config.AdaptiveTraffic = true
	config.AdaptiveDynamicRetry = true
	config.AdaptiveMinRetry = 10 * time.Millisecond
	config.AdaptiveMaxRetry = 2 * time.Second
	config.AdaptiveRetryRttScale = 1.10
	config.Nameservers = []string{"192.0.2.53"}
	config.nameserverIPs = [][4]byte{{192, 0, 2, 53}}

	tracker := newResolverTracker(config)
	tracker.RecordSent(0)
	tracker.RecordAnswer(0, 100*time.Millisecond)
	firstTimeout := tracker.RetryTimeout(0, config.RetryTimeout)

	tracker.RecordSent(0)
	tracker.RecordAnswer(0, 500*time.Millisecond)
	secondTimeout := tracker.RetryTimeout(0, config.RetryTimeout)

	if secondTimeout <= firstTimeout {
		t.Fatalf("expected higher-variance RTT samples to raise retry timeout: first=%s second=%s", firstTimeout, secondTimeout)
	}
	if secondTimeout > config.AdaptiveMaxRetry {
		t.Fatalf("retry timeout exceeded configured max: %s", secondTimeout)
	}
}
