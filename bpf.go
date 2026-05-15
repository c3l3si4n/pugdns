package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe" // Needed for size calculation

	"github.com/cilium/ebpf" // Need this for map iteration
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// --- CACHE, STOPPER, STARTEDBPF remain the same ---
var (
	// The cache is sharded to reduce lock contention from concurrent workers.
	// It is initialized in the main() function in pugdns.go.
	cache *ShardedHaxMap

	stopper    = make(chan os.Signal, 1)
	startedBPF = make(chan bool, 1)
	// Separate counters for different drop reasons
	userspaceDropCount uint64 // User-space drops (packetChan full)
	bpfDropCount       uint64 // Kernel BPF drops (ringbuf full)
	dropMutex          sync.RWMutex
	activeXDPMode      atomic.Value
)

// cacheWriteRequest is used to send data to the dedicated cache writer goroutine.
type cacheWriteRequest struct {
	fqdn    string
	payload []byte
}

// --- Definition matching the C struct ---
//
//	struct dns_event_meta {
//	    __u16 src_port;
//	    __u16 dest_port;
//	    __u16 payload_size;
//	    __u16 packet_size;
//	    __u32 src_ip;
//	};
type dnsEventMeta struct {
	SrcPort     uint16
	DestPort    uint16
	PayloadSize uint16
	PacketSize  uint16
	SrcIP       uint32
}

// Calculate size of the metadata struct dynamically
var metaSize = int(unsafe.Sizeof(dnsEventMeta{}))

// getFqdnFromDnsQuery manually parses the question section of a raw DNS payload
// to extract the FQDN. It's much faster than a full dns.Msg.Unpack().
func getFqdnFromDnsQuery(payload []byte) (string, bool) {
	fqdn, _, _, ok := parseDNSQuestionKey(payload)
	return fqdn, ok
}

func parseDNSQuestionKey(payload []byte) (string, uint16, uint16, bool) {
	if len(payload) < 16 || binary.BigEndian.Uint16(payload[4:6]) == 0 {
		return "", 0, 0, false
	}

	dnsID := binary.BigEndian.Uint16(payload[0:2])
	offset := 12
	qtypeOffset := 0
	jumps := 0
	var fqdn strings.Builder

	for {
		if offset >= len(payload) {
			return "", 0, 0, false
		}

		labelLen := int(payload[offset])
		switch {
		case labelLen == 0:
			offset++
			if qtypeOffset == 0 {
				qtypeOffset = offset
			}
			if fqdn.Len() == 0 {
				fqdn.WriteByte('.')
			}
			if qtypeOffset+4 > len(payload) {
				return "", 0, 0, false
			}
			qtype := binary.BigEndian.Uint16(payload[qtypeOffset : qtypeOffset+2])
			return fqdn.String(), qtype, dnsID, true
		case (labelLen & 0xC0) == 0xC0:
			if offset+1 >= len(payload) {
				return "", 0, 0, false
			}
			if qtypeOffset == 0 {
				qtypeOffset = offset + 2
			}
			pointer := int(labelLen&0x3F)<<8 | int(payload[offset+1])
			if pointer >= len(payload) || jumps >= 8 {
				return "", 0, 0, false
			}
			offset = pointer
			jumps++
		case (labelLen & 0xC0) != 0:
			return "", 0, 0, false
		default:
			offset++
			if offset+labelLen > len(payload) {
				return "", 0, 0, false
			}
			fqdn.Write(payload[offset : offset+labelLen])
			fqdn.WriteByte('.')
			offset += labelLen
		}
	}
}

func BpfReceiver(config *Config) {
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	atomic.StoreUint64(&bpfDropCount, 0)
	atomic.StoreUint64(&userspaceDropCount, 0)

	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Removing memlock:", err)
	}

	var objs pugdnsObjects
	var loadOptions *ebpf.CollectionOptions
	if os.Getenv("PUGDNS_BPF_LOG") != "" {
		loadOptions = &ebpf.CollectionOptions{
			Programs: ebpf.ProgramOptions{
				LogLevel:     ebpf.LogLevelInstruction,
				LogSizeStart: 8 * 1024 * 1024,
			},
		}
	}
	if err := loadPugdnsObjects(&objs, loadOptions); err != nil {
		if os.Getenv("PUGDNS_BPF_LOG") != "" {
			var verifierErr *ebpf.VerifierError
			if errors.As(err, &verifierErr) && len(verifierErr.Log) > 0 {
				log.Printf("Full eBPF verifier log:\n%s", strings.Join(verifierErr.Log, "\n"))
			}
		}
		log.Fatalf("Loading eBPF objects: %+v", err)
	}
	defer objs.Close()

	ifname := config.NIC
	iface, err := net.InterfaceByName(ifname)
	if err != nil {
		log.Fatalf("Getting interface %s: %s", ifname, err)
	}

	l, mode, err := attachXDPProgram(config, iface.Index, objs.DumpDnsPackets)
	if err != nil {
		log.Fatal("Attaching XDP:", err)
	}
	activeXDPMode.Store(mode)
	appLogger.Info("Attached BPF receiver in %s XDP mode", mode)
	defer l.Close()
	defer activeXDPMode.Store("")

	rd, err := ringbuf.NewReader(objs.Events)
	if err != nil {
		log.Fatalf("opening ringbuf reader: %s", err)
	}
	// Defer rd.Close() handled by the stopper goroutine now

	// Goroutine to monitor BPF kernel drops
	go func() {
		ticker := time.NewTicker(2 * time.Second) // Check periodically
		defer ticker.Stop()

		// Assuming 'drops' map is defined as BPF_MAP_TYPE_PERCPU_ARRAY in C
		// and loaded correctly into objs.Drops (type *ebpf.Map)
		if objs.Drops == nil {
			log.Println("Warning: BPF drops map not loaded, cannot monitor kernel drops.")
			return
		}
		if objs.Drops.Type() != ebpf.PerCPUArray {
			log.Printf("Warning: BPF drops map is not PerCPUArray (type: %s), cannot monitor kernel drops correctly.", objs.Drops.Type())
			return
		}

		var perCPUValues []uint64 // Slice to hold values from all CPUs

		for {
			select {
			case <-stopper:
				return
			case <-ticker.C:
				var key uint32 = 0 // Key is always 0 for the first entry in the array
				var currentTotalDrops uint64

				// Lookup retrieves values for the key across all possible CPUs.
				// The map needs to be PerCPUArray or PerCPUHash.
				// We need to provide a slice large enough or nil.
				// Providing nil might be less efficient if map isn't empty often.
				// Let's try with a pre-sized slice based on NumCPU.
				if cap(perCPUValues) < runtime.NumCPU() {
					perCPUValues = make([]uint64, runtime.NumCPU())
				}

				// Lookup expects a pointer to a slice for PerCPU maps
				if err := objs.Drops.Lookup(&key, &perCPUValues); err == nil {
					for _, v := range perCPUValues {
						currentTotalDrops += v
					}

					dropMutex.Lock()
					// Only log if the count has increased
					if currentTotalDrops > bpfDropCount {
						log.Printf("Warning: %d new BPF ring buffer drops detected (total %d)", currentTotalDrops-bpfDropCount, currentTotalDrops)
						bpfDropCount = currentTotalDrops // Update the tracked total
					}
					dropMutex.Unlock()

				} else if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOENT) {
					// Log other errors (like permission issues, etc.)
					log.Printf("Error reading BPF drops map: %v", err)
					// Prevent spamming logs if map reading consistently fails
					time.Sleep(10 * time.Second)
				}
			}
		}
	}()

	// Goroutine to close the ring buffer reader when stopper is signaled
	go func() {
		<-stopper
		if err := rd.Close(); err != nil {
			log.Fatalf("closing ringbuf reader: %s", err)
		}
	}()

	startedBPF <- true // Signal main thread that BPF is ready

	var record ringbuf.Record

	// A single, tight loop for processing packets synchronously.
	// This avoids channel and goroutine overhead, which was the bottleneck.
	for {
		err := rd.ReadInto(&record) // Blocking read with reusable sample storage.
		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				break // Exit loop cleanly
			}
			log.Printf("Error reading from ring buffer: %s", err)
			continue
		}

		// The record's memory is only valid until the next Read() call.
		// We process it immediately and make a right-sized copy for the cache.
		rawSample := record.RawSample
		atomic.AddUint64(&ringbufRecordsRead, 1)
		atomic.AddUint64(&ringbufBytesRead, uint64(len(rawSample)))

		if len(rawSample) < metaSize {
			atomic.AddUint64(&ringbufMalformedRecords, 1)
			continue
		}

		// Manually decode metadata
		metaDestPort := binary.LittleEndian.Uint16(rawSample[2:4])
		metaPayloadSize := binary.LittleEndian.Uint16(rawSample[4:6])
		metaPacketSize := binary.LittleEndian.Uint16(rawSample[6:8])
		var resolverIP [4]byte
		copy(resolverIP[:], rawSample[8:12])

		if metaPayloadSize == 0 {
			atomic.AddUint64(&ringbufMalformedRecords, 1)
			continue
		}
		if int(metaPayloadSize) > len(rawSample)-metaSize {
			atomic.AddUint64(&ringbufMalformedRecords, 1)
			continue
		}

		dnsPayload := rawSample[metaSize : metaSize+int(metaPayloadSize)]
		atomic.AddUint64(&dnsPayloadBytesReceived, uint64(len(dnsPayload)))
		atomic.AddUint64(&rxFrameBytesReceived, uint64(metaPacketSize))

		if iterativeXDPResponseRouterActive() {
			if len(dnsPayload) < 2 {
				atomic.AddUint64(&ringbufMalformedRecords, 1)
				continue
			}
			dnsID := binary.BigEndian.Uint16(dnsPayload[0:2])
			if dispatchIterativeXDPResponse(resolverIP, metaDestPort, dnsID, dnsPayload) {
				atomic.AddUint64(&usefulRxFrameBytes, uint64(metaPacketSize))
				atomic.AddUint64(&receivedPackets, 1)
			}
			continue
		}

		fqdn, _, _, ok := parseDNSQuestionKey(dnsPayload)
		if !ok {
			atomic.AddUint64(&ringbufNameParseFailures, 1)
			continue
		}

		// This is the single, essential copy to prevent the ring buffer's
		// memory from being held in our recursive response cache.
		payloadToCache := make([]byte, len(dnsPayload))
		copy(payloadToCache, dnsPayload)

		cache.Set(fqdn, payloadToCache)
		notifyResponse(fqdn, resolverIP)
		atomic.AddUint64(&usefulRxFrameBytes, uint64(metaPacketSize))
		atomic.AddUint64(&cacheWrites, 1)
		atomic.AddUint64(&receivedPackets, 1)

	}
}

func attachXDPProgram(config *Config, ifindex int, program *ebpf.Program) (link.Link, string, error) {
	mode := "auto"
	if config != nil && config.XDPMode != "" {
		mode = strings.ToLower(strings.TrimSpace(config.XDPMode))
	}

	switch mode {
	case "driver":
		attached, err := link.AttachXDP(link.XDPOptions{Program: program, Interface: ifindex, Flags: link.XDPDriverMode})
		return attached, "driver", err
	case "generic":
		attached, err := link.AttachXDP(link.XDPOptions{Program: program, Interface: ifindex, Flags: link.XDPGenericMode})
		return attached, "generic", err
	default:
		attached, driverErr := link.AttachXDP(link.XDPOptions{Program: program, Interface: ifindex, Flags: link.XDPDriverMode})
		if driverErr == nil {
			return attached, "driver", nil
		}
		attached, genericErr := link.AttachXDP(link.XDPOptions{Program: program, Interface: ifindex, Flags: link.XDPGenericMode})
		if genericErr == nil {
			appLogger.Info("Native XDP attach failed, using generic mode: %v", driverErr)
			return attached, "generic", nil
		}
		return nil, "", fmt.Errorf("driver attach failed: %w; generic attach failed: %w", driverErr, genericErr)
	}
}

func currentXDPAttachMode() string {
	value := activeXDPMode.Load()
	if mode, ok := value.(string); ok && mode != "" {
		return mode
	}
	return "unknown"
}
