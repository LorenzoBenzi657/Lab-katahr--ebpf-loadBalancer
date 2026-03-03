#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_endian.h>

#define TX_KEY 0
#define MAX_BACKENDS 3  /* numero massimo di backend */

/* --- Mappe --- */
struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u32);
} tx_port_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, MAX_BACKENDS);
} usage_map SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_BACKENDS);
    __type(key, __u32);
    __type(value, __u64);
} backend_conn_cnt SEC(".maps");

struct flow_key {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
};

struct flow_stats {
    __u64 packet_count;
    __u64 byte_count;
    __u64 first_ts;
    __u64 last_ts;
    __u64 avg_bps;
    __u64 old_bps;
    int   backend_idx;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct flow_key);
    __type(value, struct flow_stats);
    __uint(max_entries, 10240);
} flow_map SEC(".maps");

/* --- Helper: IP dei backend --- */
static __always_inline __u32 get_backend_ip(int idx)
{
    switch (idx) {
    case 0: return bpf_htonl(0xC0A80202); // 192.168.2.2
    case 1: return bpf_htonl(0xC0A80203); // 192.168.2.3
    case 2: return bpf_htonl(0xC0A80204); // 192.168.2.4
    default:
        return bpf_htonl(0xC0A80202);     // fallback
    }
}

/* --- Helper: MAC dei backend + MAC sorgente (eth1) --- */
static __always_inline void set_backend_mac(struct ethhdr *eth, int idx, void *data_end)
{
    if ((void *)eth + sizeof(*eth) > data_end)
        return;

    switch (idx) {
    case 0:
        eth->h_dest[0] = 0x00; eth->h_dest[1] = 0x00;
        eth->h_dest[2] = 0x00; eth->h_dest[3] = 0x00;
        eth->h_dest[4] = 0x00; eth->h_dest[5] = 0xA0;
        break;
    case 1:
        eth->h_dest[0] = 0x00; eth->h_dest[1] = 0x00;
        eth->h_dest[2] = 0x00; eth->h_dest[3] = 0x00;
        eth->h_dest[4] = 0x00; eth->h_dest[5] = 0xA1;
        break;
    case 2:
        eth->h_dest[0] = 0x00; eth->h_dest[1] = 0x00;
        eth->h_dest[2] = 0x00; eth->h_dest[3] = 0x00;
        eth->h_dest[4] = 0x00; eth->h_dest[5] = 0xA2;
        break;
    default:
        eth->h_dest[0] = 0x00; eth->h_dest[1] = 0x00;
        eth->h_dest[2] = 0x00; eth->h_dest[3] = 0x00;
        eth->h_dest[4] = 0x00; eth->h_dest[5] = 0xA0;
        break;
    }

    /* MAC sorgente: MAC dell'uscita (eth1) nel tuo lab */
    eth->h_source[0] = 0x00; eth->h_source[1] = 0x00;
    eth->h_source[2] = 0x00; eth->h_source[3] = 0x00;
    eth->h_source[4] = 0x00; eth->h_source[5] = 0xf1;
}

/* --- Patch minima: backend determinato da sport % MAX_BACKENDS --- */
static __always_inline int pick_backend_test(const struct flow_key *k)
{
    /* sport è in network order: converti a host order prima del modulo */
    __u16 sport_host = bpf_ntohs(k->sport);
    return sport_host % MAX_BACKENDS;
}

/* --- Update checksum IP (incrementale) quando cambia daddr --- */
static __always_inline void update_ip_checksum(struct iphdr *iph, __u32 old_ip, __u32 new_ip)
{
    __u32 csum = iph->check;
    csum = bpf_csum_diff(&old_ip, sizeof(old_ip),
                         &new_ip, sizeof(new_ip),
                         csum);
    iph->check = ~((~csum) & 0xffff);
}

/* --- Programma XDP --- */
SEC("xdp")
int xdp_lb_redirect(struct xdp_md *ctx)
{
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    /* Ethernet */
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return XDP_PASS;

    /* IPv4 */
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;

    if (iph->protocol != IPPROTO_UDP)
        return XDP_PASS;

    __u32 ip_hdr_len = iph->ihl * 4;
    struct udphdr *udph = (void *)((char *)iph + ip_hdr_len);
    if ((void *)(udph + 1) > data_end)
        return XDP_PASS;

    /* 5-tuple */
    struct flow_key fkey = {
        .saddr = iph->saddr,
        .daddr = iph->daddr,
        .sport = udph->source,
        .dport = udph->dest
    };

    __u64 ip_len = bpf_ntohs(iph->tot_len);
    __u64 now    = bpf_ktime_get_ns();

    /* stats per flusso */
    struct flow_stats *stats = bpf_map_lookup_elem(&flow_map, &fkey);
    if (!stats) {
        struct flow_stats new_stats = {
            .packet_count = 1,
            .byte_count   = ip_len,
            .first_ts     = now,
            .last_ts      = now,
            .avg_bps      = 0,
            .old_bps      = 0,
        };

        /* PATCH: scegli backend garantendo 3 bucket con 4444/4445/4446 */
        int idx = pick_backend_test(&fkey);
        new_stats.backend_idx = idx;

        /* NUOVO: incrementa contatore connessioni per questo backend */
        __u32 ckey = idx;
        __u64 one = 1;
        __u64 *conn_val = bpf_map_lookup_elem(&backend_conn_cnt, &ckey);
        if (conn_val) {
            __sync_fetch_and_add(conn_val, 1);
        } else {
            bpf_map_update_elem(&backend_conn_cnt, &ckey, &one, BPF_ANY);
        }

        bpf_map_update_elem(&flow_map, &fkey, &new_stats, BPF_ANY);
        stats = bpf_map_lookup_elem(&flow_map, &fkey);
        if (!stats)
            return XDP_PASS;
    } else {
        /* aggiornamento semplice */
        stats->packet_count++;
        stats->byte_count += ip_len;
        stats->last_ts = now;

        if (stats->packet_count > 1) {
            __u64 duration = stats->last_ts - stats->first_ts;
            if (duration > 0) {
                __u64 new_bps = (stats->byte_count * 1000000000ULL) / duration;
                __u64 old_bps = stats->avg_bps;
                stats->avg_bps = new_bps;

                /* usage_map facoltativa */
                __u64 diff = 0;
                if (new_bps > old_bps) diff = new_bps - old_bps;
                else                   diff = 0 - (old_bps - new_bps);

                __u32 bkey = stats->backend_idx;
                __u64 *usage_val = bpf_map_lookup_elem(&usage_map, &bkey);
                if (usage_val) {
                    __sync_fetch_and_add(usage_val, diff);
                }
            }
        }
    }

    /* Reindirizzamento: riscrivi IP/MAC e manda su DEVMAP->eth1 */
    int backend_idx = stats->backend_idx;

    __u32 old_daddr = iph->daddr;
    __u32 new_daddr = get_backend_ip(backend_idx);

    update_ip_checksum(iph, old_daddr, new_daddr);
    iph->daddr = new_daddr;

    /* IPv4: checksum UDP è opzionale -> azzera dopo il cambio IP */
    udph->check = 0;

    set_backend_mac(eth, backend_idx, data_end);

    return bpf_redirect_map(&tx_port_map, TX_KEY, 0);
}

char _license[] SEC("license") = "GPL";
