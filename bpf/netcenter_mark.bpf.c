#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/socket.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#define NETCENTER_MARK_BASE 0x4e430000u
#define NETCENTER_MARK_MASK 0xffff0000u
#define NETCENTER_AF_INET 2
#define NETCENTER_AF_INET6 10
#define NETCENTER_SOCK_STREAM 1
#define NETCENTER_SOCK_DGRAM 2

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);
    __type(value, __u32);
    __uint(max_entries, 4096);
} cgroup_mark_map SEC(".maps");

static __always_inline int is_netcenter_mark(__u32 mark) {
    return (mark & NETCENTER_MARK_MASK) == NETCENTER_MARK_BASE;
}

static __always_inline int has_ip_version(void *network, void *data_end, __u8 version) {
    __u8 *version_ihl = network;
    return (void *)(version_ihl + 1) <= data_end && (*version_ihl >> 4) == version;
}

SEC("cgroup/sock_create")
int netcenter_mark_socket(struct bpf_sock *sock) {
    if (sock->family != NETCENTER_AF_INET && sock->family != NETCENTER_AF_INET6)
        return 1;
    if (sock->type != NETCENTER_SOCK_STREAM && sock->type != NETCENTER_SOCK_DGRAM)
        return 1;

    __u64 cgroup_id = bpf_get_current_cgroup_id();
    __u32 *mark = bpf_map_lookup_elem(&cgroup_mark_map, &cgroup_id);
    if (!mark || !is_netcenter_mark(*mark))
        return 1;

    sock->mark = *mark;
    return 1;
}

static __always_inline int classify_socket_mark(struct __sk_buff *skb, struct bpf_sock *sock) {
    if (!sock)
        return TC_ACT_PIPE;

    __u32 mark = sock->mark;
    if (is_netcenter_mark(mark))
        skb->mark = mark;

    bpf_sk_release(sock);
    return TC_ACT_PIPE;
}

static __always_inline int classify_ipv4(struct __sk_buff *skb, void *network, void *data_end) {
    struct iphdr *ip = network;
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_PIPE;
    if (ip->version != 4 || ip->ihl < 5)
        return TC_ACT_PIPE;

    void *transport = (void *)ip + ip->ihl * 4;
    if (transport > data_end)
        return TC_ACT_PIPE;

    struct bpf_sock_tuple tuple = {};
    tuple.ipv4.saddr = ip->saddr;
    tuple.ipv4.daddr = ip->daddr;

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = transport;
        if ((void *)(tcp + 1) > data_end)
            return TC_ACT_PIPE;
        tuple.ipv4.sport = tcp->source;
        tuple.ipv4.dport = tcp->dest;
        return classify_socket_mark(
            skb,
            bpf_sk_lookup_tcp(
                skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0));
    }

    if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = transport;
        if ((void *)(udp + 1) > data_end)
            return TC_ACT_PIPE;
        tuple.ipv4.sport = udp->source;
        tuple.ipv4.dport = udp->dest;
        return classify_socket_mark(
            skb,
            bpf_sk_lookup_udp(
                skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0));
    }

    return TC_ACT_PIPE;
}

static __always_inline int classify_ipv6(struct __sk_buff *skb, void *network, void *data_end) {
    struct ipv6hdr *ip = network;
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_PIPE;
    if (ip->version != 6)
        return TC_ACT_PIPE;

    void *transport = ip + 1;
    if (transport > data_end)
        return TC_ACT_PIPE;

    struct bpf_sock_tuple tuple = {};
    __builtin_memcpy(tuple.ipv6.saddr, &ip->saddr, sizeof(tuple.ipv6.saddr));
    __builtin_memcpy(tuple.ipv6.daddr, &ip->daddr, sizeof(tuple.ipv6.daddr));

    if (ip->nexthdr == IPPROTO_TCP) {
        struct tcphdr *tcp = transport;
        if ((void *)(tcp + 1) > data_end)
            return TC_ACT_PIPE;
        tuple.ipv6.sport = tcp->source;
        tuple.ipv6.dport = tcp->dest;
        return classify_socket_mark(
            skb,
            bpf_sk_lookup_tcp(
                skb, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0));
    }

    if (ip->nexthdr == IPPROTO_UDP) {
        struct udphdr *udp = transport;
        if ((void *)(udp + 1) > data_end)
            return TC_ACT_PIPE;
        tuple.ipv6.sport = udp->source;
        tuple.ipv6.dport = udp->dest;
        return classify_socket_mark(
            skb,
            bpf_sk_lookup_udp(
                skb, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0));
    }

    return TC_ACT_PIPE;
}

SEC("action")
int netcenter_ingress_action(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;

    if ((void *)(eth + 1) <= data_end) {
        void *network = eth + 1;

        if (eth->h_proto == bpf_htons(ETH_P_IP) &&
            has_ip_version(network, data_end, 4))
            return classify_ipv4(skb, network, data_end);
        if (eth->h_proto == bpf_htons(ETH_P_IPV6) &&
            has_ip_version(network, data_end, 6))
            return classify_ipv6(skb, network, data_end);
    }

    /*
     * TUN interfaces expose raw L3 packets at tc ingress. Their skb protocol
     * still identifies IPv4/IPv6, but no Ethernet header precedes the packet.
     */
    if (skb->protocol == bpf_htons(ETH_P_IP) && has_ip_version(data, data_end, 4))
        return classify_ipv4(skb, data, data_end);
    if (skb->protocol == bpf_htons(ETH_P_IPV6) && has_ip_version(data, data_end, 6))
        return classify_ipv6(skb, data, data_end);

    return TC_ACT_PIPE;
}

char _license[] SEC("license") = "GPL";
