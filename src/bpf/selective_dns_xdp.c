// SPDX-License-Identifier: GPL-2.0
//
// Selective DNS ingress program for pugdns.
//
// Matching DNS replies are copied into a BPF ring buffer and then dropped so
// they do not continue through the normal kernel UDP, nftables, and conntrack
// paths. Non-matches and capture failures still pass through unchanged.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/udp.h>

#ifndef SEC
#define SEC(name) __attribute__((section(name), used))
#endif

#ifndef __uint
#define __uint(name, val) int (*name)[val]
#endif

#ifndef __type
#define __type(name, val) typeof(val) *name
#endif

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#ifndef bpf_htons
#define bpf_htons(x) __builtin_bswap16(x)
#endif
#ifndef bpf_ntohs
#define bpf_ntohs(x) __builtin_bswap16(x)
#endif
#else
#ifndef bpf_htons
#define bpf_htons(x) (x)
#endif
#ifndef bpf_ntohs
#define bpf_ntohs(x) (x)
#endif
#endif

#define PUGDNS_DNS_SOURCE_PORT 53
#define PUGDNS_MIN_DNS_DEST_PORT 61000
#define PUGDNS_MAX_DNS_DEST_PORT 65535
#define PUGDNS_MAX_DNS_PAYLOAD 1500

struct dns_event_meta {
    __u16 src_port;
    __u16 dest_port;
    __u16 payload_size;
    __u16 packet_size;
    __u32 src_ip;
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 27);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drops SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} filtered SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u32);
} active_dns_queries SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 65536);
    __type(key, __u32);
    __type(value, __u32);
} active_dns_ports SEC(".maps");

static void *(*bpf_ringbuf_reserve)(void *ringbuf, __u64 size, __u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, __u64 flags) = (void *)132;
static void (*bpf_ringbuf_discard)(void *data, __u64 flags) = (void *)133;
static long (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *src) = (void *)113;
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;

static const __u64 reserve_size = sizeof(struct dns_event_meta) + PUGDNS_MAX_DNS_PAYLOAD;

static __always_inline void count_ring_drop(void)
{
    __u32 zero = 0;
    __u64 *drop_count = bpf_map_lookup_elem(&drops, &zero);
    if (drop_count)
        *drop_count += 1;
}

static __always_inline void count_filtered_response(void)
{
    __u32 zero = 0;
    __u64 *filtered_count = bpf_map_lookup_elem(&filtered, &zero);
    if (filtered_count)
        *filtered_count += 1;
}

static __always_inline int parse_dns_response(
    void *data,
    void *data_end,
    struct iphdr **ip_out,
    struct udphdr **udp_out,
    void **payload_out,
    __u16 *payload_size_out,
    __u16 *packet_size_out)
{
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) > data_end)
        return 0;
    __u64 packet_size = (__u64)data_end - (__u64)data;
    if (packet_size > 0xffff)
        return 0;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return 0;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return 0;
    if (ip->version != 4 || ip->protocol != IPPROTO_UDP)
        return 0;

    __u32 ip_header_len = (__u32)ip->ihl * 4;
    if (ip_header_len < sizeof(*ip))
        return 0;
    if ((void *)ip + ip_header_len > data_end)
        return 0;

    struct udphdr *udp = (void *)ip + ip_header_len;
    if ((void *)(udp + 1) > data_end)
        return 0;
    if (udp->source != bpf_htons(PUGDNS_DNS_SOURCE_PORT))
        return 0;

    __u32 dest_port = bpf_ntohs(udp->dest);
    if (dest_port < PUGDNS_MIN_DNS_DEST_PORT ||
        dest_port > PUGDNS_MAX_DNS_DEST_PORT)
        return 0;

    __u32 udp_len = bpf_ntohs(udp->len);
    if (udp_len <= sizeof(*udp))
        return 0;

    __u32 payload_size = udp_len - sizeof(*udp);
    if (payload_size > PUGDNS_MAX_DNS_PAYLOAD)
        return 0;

    void *payload = (void *)(udp + 1);
    if ((void *)((__u8 *)payload + payload_size) > data_end)
        return 0;

    *ip_out = ip;
    *udp_out = udp;
    *payload_out = payload;
    *payload_size_out = (__u16)payload_size;
    *packet_size_out = (__u16)packet_size;
    return 1;
}

static __always_inline int active_query_present(
    struct udphdr *udp,
    void *payload,
    void *data_end,
    __u16 payload_size)
{
    __u8 *dns = payload;
    if (payload_size < 2 || (void *)(dns + 2) > data_end)
        return 0;

    __u32 dest_port = bpf_ntohs(udp->dest);
    __u32 dns_id = ((__u32)dns[0] << 8) | (__u32)dns[1];
    __u32 active_key = (dest_port << 16) | dns_id;
    __u32 *active = bpf_map_lookup_elem(&active_dns_queries, &active_key);
    return active != 0;
}

static __always_inline int active_port_present(struct udphdr *udp)
{
    __u32 dest_port = bpf_ntohs(udp->dest);
    __u32 *active = bpf_map_lookup_elem(&active_dns_ports, &dest_port);
    return active != 0 && *active != 0;
}

static __always_inline int submit_dns_event(
    struct iphdr *ip,
    struct udphdr *udp,
    void *payload,
    __u16 payload_size,
    __u16 packet_size)
{
    struct dns_event_meta *meta = bpf_ringbuf_reserve(&events, reserve_size, 0);
    if (!meta) {
        count_ring_drop();
        return XDP_PASS;
    }

    meta->src_port = PUGDNS_DNS_SOURCE_PORT;
    meta->dest_port = bpf_ntohs(udp->dest);
    meta->payload_size = payload_size;
    meta->packet_size = packet_size;
    meta->src_ip = ip->saddr;

    long ret = bpf_probe_read_kernel((void *)meta + sizeof(*meta), payload_size, payload);
    if (ret < 0) {
        bpf_ringbuf_discard(meta, 0);
        return XDP_PASS;
    }

    bpf_ringbuf_submit(meta, 0);
    return XDP_DROP;
}

SEC("xdp")
int xdp_sock_prog(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct iphdr *ip;
    struct udphdr *udp;
    void *payload;
    __u16 payload_size;
    __u16 packet_size;

    if (!parse_dns_response(
            data,
            data_end,
            &ip,
            &udp,
            &payload,
            &payload_size,
            &packet_size))
        return XDP_PASS;

    return submit_dns_event(ip, udp, payload, payload_size, packet_size);
}

SEC("xdp")
int xdp_sock_prog_active(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct iphdr *ip;
    struct udphdr *udp;
    void *payload;
    __u16 payload_size;
    __u16 packet_size;

    if (!parse_dns_response(
            data,
            data_end,
            &ip,
            &udp,
            &payload,
            &payload_size,
            &packet_size))
        return XDP_PASS;

    if (!active_query_present(udp, payload, data_end, payload_size)) {
        count_filtered_response();
        return XDP_PASS;
    }

    return submit_dns_event(ip, udp, payload, payload_size, packet_size);
}

SEC("xdp")
int xdp_sock_prog_port_active(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct iphdr *ip;
    struct udphdr *udp;
    void *payload;
    __u16 payload_size;
    __u16 packet_size;

    if (!parse_dns_response(
            data,
            data_end,
            &ip,
            &udp,
            &payload,
            &payload_size,
            &packet_size))
        return XDP_PASS;

    if (!active_port_present(udp)) {
        count_filtered_response();
        return XDP_PASS;
    }

    return submit_dns_event(ip, udp, payload, payload_size, packet_size);
}

char _license[] SEC("license") = "GPL";
