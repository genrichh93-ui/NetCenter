#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

struct cgroup_stats {
    __u64 rx_bytes;
    __u64 rx_packets;
    __u64 tx_bytes;
    __u64 tx_packets;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u64);
    __type(value, struct cgroup_stats);
    __uint(max_entries, 2048);
} cgroup_stats_map SEC(".maps");

SEC("cgroup_skb/ingress")
int count_ingress(struct __sk_buff *skb) {
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    if (!cgroup_id)
        return 1;

    struct cgroup_stats *stats = bpf_map_lookup_elem(&cgroup_stats_map, &cgroup_id);
    if (stats) {
        __sync_fetch_and_add(&stats->rx_bytes, skb->len);
        __sync_fetch_and_add(&stats->rx_packets, 1);
    } else {
        struct cgroup_stats new_stats = {
            .rx_bytes = skb->len,
            .rx_packets = 1,
            .tx_bytes = 0,
            .tx_packets = 0,
        };
        bpf_map_update_elem(&cgroup_stats_map, &cgroup_id, &new_stats, BPF_NOEXIST);
    }

    return 1;
}

SEC("cgroup_skb/egress")
int count_egress(struct __sk_buff *skb) {
    __u64 cgroup_id = bpf_get_current_cgroup_id();
    if (!cgroup_id)
        return 1;

    struct cgroup_stats *stats = bpf_map_lookup_elem(&cgroup_stats_map, &cgroup_id);
    if (stats) {
        __sync_fetch_and_add(&stats->tx_bytes, skb->len);
        __sync_fetch_and_add(&stats->tx_packets, 1);
    } else {
        struct cgroup_stats new_stats = {
            .rx_bytes = 0,
            .rx_packets = 0,
            .tx_bytes = skb->len,
            .tx_packets = 1,
        };
        bpf_map_update_elem(&cgroup_stats_map, &cgroup_id, &new_stats, BPF_NOEXIST);
    }

    return 1;
}

char _license[] SEC("license") = "GPL";
