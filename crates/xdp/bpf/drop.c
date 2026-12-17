#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) __typeof__(val) *name
#define be16(x) ((__u16)__builtin_bswap16(x))

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)BPF_FUNC_ktime_get_ns;
static long (*bpf_xdp_load_bytes)(struct xdp_md *ctx, __u32 offset, void *buf, __u32 len) = (void *)BPF_FUNC_xdp_load_bytes;

// Banned until the value, in CLOCK_MONOTONIC nanoseconds. Room for the
// shield's own 100,000 bans (`capacity.bans`); an LRU map is allocated whole,
// about 10 MB at this size.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1 << 17);
	__type(key, __u32);
	__type(value, __u64);
} banned_v4 SEC(".maps");

// Keyed by the first eight bytes of the address.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1 << 17);
	__type(key, __u64);
	__type(value, __u64);
} banned_v6 SEC(".maps");

// The proxy's ports, in network order.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u16);
	__type(value, __u8);
} ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} dropped SEC(".maps");

struct vlan {
	__be16 tci;
	__be16 proto;
};

static __attribute__((always_inline)) int banned(void *map, const void *key)
{
	__u64 *until = bpf_map_lookup_elem(map, key);
	return until && bpf_ktime_get_ns() < *until;
}

SEC("xdp")
int drop_banned(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > end)
		return XDP_PASS;
	__u16 proto = eth->h_proto;
	void *l3 = eth + 1;
	__u32 l3_at = sizeof(*eth);
	if (proto == be16(ETH_P_8021Q) || proto == be16(ETH_P_8021AD)) {
		struct vlan *vlan = l3;
		if ((void *)(vlan + 1) > end)
			return XDP_PASS;
		proto = vlan->proto;
		l3 = vlan + 1;
		l3_at += sizeof(*vlan);
	}

	int hit;
	if (proto == be16(ETH_P_IP)) {
		struct iphdr *ip = l3;
		if ((void *)(ip + 1) > end || ip->protocol != IPPROTO_TCP || (ip->frag_off & be16(0x1fff)))
			return XDP_PASS;
		// The TCP header starts after the IP options. A packet pointer moved
		// by a length read from the packet needs CAP_PERFMON; the helper
		// reads at any offset without it.
		__u16 dest;
		if (bpf_xdp_load_bytes(ctx, l3_at + ip->ihl * 4 + 2, &dest, sizeof(dest)) || !bpf_map_lookup_elem(&ports, &dest))
			return XDP_PASS;
		__u32 key = ip->saddr;
		hit = banned(&banned_v4, &key);
	} else if (proto == be16(ETH_P_IPV6)) {
		struct ipv6hdr *ip6 = l3;
		if ((void *)(ip6 + 1) > end || ip6->nexthdr != IPPROTO_TCP)
			return XDP_PASS;
		struct tcphdr *tcp = (void *)(ip6 + 1);
		if ((void *)(tcp + 1) > end || !bpf_map_lookup_elem(&ports, &tcp->dest))
			return XDP_PASS;
		__u64 key;
		__builtin_memcpy(&key, &ip6->saddr, sizeof(key));
		hit = banned(&banned_v6, &key);
	} else {
		return XDP_PASS;
	}
	if (!hit)
		return XDP_PASS;

	__u32 zero = 0;
	__u64 *count = bpf_map_lookup_elem(&dropped, &zero);
	if (count)
		*count += 1;
	return XDP_DROP;
}

// Only helpers open to any licence are used.
char _license[] SEC("license") = "PolyForm-Noncommercial-1.0.0";
