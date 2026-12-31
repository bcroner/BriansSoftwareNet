/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 Brian Edward Croner */
/*
 * On bare metal this runs with the MMU off and often with FP/SIMD trapped, so a
 * compiler-generated q-register copy or a merged unaligned load is a fatal
 * exception. Forbid both here, whatever flags the including OS builds with.
 */
#if defined(__aarch64__) && defined(__GNUC__) && !defined(__clang__) && !__STDC_HOSTED__
#pragma GCC target("general-regs-only", "strict-align")
#endif

#include "bs_net.h"

/* Stops the optimizer from turning a byte loop into a memcpy/memset call. */
#if defined(__GNUC__)
#define KEEP_LOOP() __asm__ volatile("")
#else
#define KEEP_LOOP() ((void)0)
#endif

#define ETH_HDR     14
#define IP_HDR      20
#define UDP_HDR     8
#define TCP_HDR     20
#define MTU_FRAME   1514

#define PROTO_TCP   6
#define PROTO_UDP   17

#define TCP_FIN     0x01
#define TCP_SYN     0x02
#define TCP_RST     0x04
#define TCP_PSH     0x08
#define TCP_ACK     0x10
#define TCP_MSS     1460
/* Eight full segments: a burst that fits in the driver's 16-buffer RX ring. */
#define TCP_WINDOW  (8 * TCP_MSS)

#define ARP_SLOTS     8
#define ARP_TTL_MS    60000u
#define ARP_TTL_USES  64
#define UDP_PORTS     8
#define UDP_QUEUE     4
#define SPINS_PER_MS  4000u   /* poll budget when there is no clock */

#define BROADCAST_IP  0xFFFFFFFFu

static bs_net_nic_ops_t nic;
static bs_net_config_t  cfg;
static uint8_t rx_pkt[1600];
static uint8_t tx_pkt[1600];

/* ---- byte helpers ------------------------------------------------------ */

static void mem_cpy(void *d, const void *s, int n) {
    uint8_t *dp = (uint8_t *)d;
    const uint8_t *sp = (const uint8_t *)s;
    for (int i = 0; i < n; i++) { dp[i] = sp[i]; KEEP_LOOP(); }
}

static void mem_set(void *d, uint8_t v, int n) {
    uint8_t *dp = (uint8_t *)d;
    for (int i = 0; i < n; i++) { dp[i] = v; KEEP_LOOP(); }
}

static uint16_t get16(const uint8_t *p) { return (uint16_t)(((uint32_t)p[0] << 8) | p[1]); }
static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v); }

static void net_log(const char *s) {
    if (nic.log) nic.log(s);
}

void bs_net_format_ip(uint32_t ip, char *buf) {
    int pos = 0;
    for (int oct = 3; oct >= 0; oct--) {
        unsigned v = (ip >> (oct * 8)) & 0xFFu;
        if (v >= 100) buf[pos++] = (char)('0' + v / 100);
        if (v >= 10)  buf[pos++] = (char)('0' + (v / 10) % 10);
        buf[pos++] = (char)('0' + v % 10);
        if (oct > 0) buf[pos++] = '.';
    }
    buf[pos] = '\0';
}

/* ---- time and identifiers ---------------------------------------------- */

static int clock_ms(uint32_t *out) {
    if (nic.now_ms) { *out = nic.now_ms(); return 1; }
#if defined(__aarch64__) && defined(__GNUC__) && !__STDC_HOSTED__
    uint64_t count, freq;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(freq));
    if (freq >= 1000) {
        __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(count));
        *out = (uint32_t)(count / (freq / 1000));
        return 1;
    }
#endif
    return 0;
}

typedef struct {
    uint32_t start, ms, spins;
} deadline_t;

static void deadline_set(deadline_t *d, uint32_t ms) {
    d->ms = ms;
    d->spins = ms * SPINS_PER_MS;
    d->start = 0;
    (void)clock_ms(&d->start);
}

static int deadline_passed(deadline_t *d) {
    uint32_t now;
    if (clock_ms(&now)) return now - d->start >= d->ms;
    if (d->spins == 0) return 1;
    d->spins--;
    return 0;
}

/* Varies ports, sequence numbers and IDs between calls. Not cryptographic. */
static uint32_t next_id(void) {
    static uint32_t state = 0x42534E54u;
    uint32_t now = 0;
    (void)clock_ms(&now);
    state ^= now ^ get32(cfg.mac + 2);
    if (!state) state = 0x42534E54u;
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

/* ---- checksums and transmit -------------------------------------------- */

static uint32_t sum16(uint32_t sum, const uint8_t *p, int len) {
    for (int i = 0; i + 1 < len; i += 2) sum += get16(p + i);
    if (len & 1) sum += (uint32_t)p[len - 1] << 8;
    return sum;
}

static uint16_t sum_fold(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return (uint16_t)(~sum & 0xFFFFu);
}

static uint16_t l4_checksum(uint32_t src, uint32_t dst, uint8_t proto, const uint8_t *seg, int len) {
    uint32_t sum = (src >> 16) + (src & 0xFFFFu) + (dst >> 16) + (dst & 0xFFFFu);
    return sum_fold(sum16(sum + proto + (uint32_t)len, seg, len));
}

static void send_arp(uint16_t op, const uint8_t dst_mac[6], uint32_t target_ip) {
    uint8_t *a = tx_pkt + ETH_HDR;
    mem_cpy(tx_pkt, dst_mac, 6);
    mem_cpy(tx_pkt + 6, cfg.mac, 6);
    put16(tx_pkt + 12, 0x0806);
    put16(a, 1);
    put16(a + 2, 0x0800);
    a[4] = 6; a[5] = 4;
    put16(a + 6, op);
    mem_cpy(a + 8, cfg.mac, 6);
    put32(a + 14, cfg.local_ip);
    if (op == 1) mem_set(a + 18, 0, 6);
    else mem_cpy(a + 18, dst_mac, 6);
    put32(a + 24, target_ip);
    nic.send_frame(tx_pkt, 42);
}

/* Wraps the l4_len bytes already placed after the IP header and sends them. */
static void send_ip(const uint8_t dst_mac[6], uint32_t src, uint32_t dst, uint8_t proto, int l4_len) {
    uint8_t *ip = tx_pkt + ETH_HDR;
    mem_cpy(tx_pkt, dst_mac, 6);
    mem_cpy(tx_pkt + 6, cfg.mac, 6);
    put16(tx_pkt + 12, 0x0800);
    mem_set(ip, 0, IP_HDR);
    ip[0] = 0x45;
    put16(ip + 2, (uint32_t)(IP_HDR + l4_len));
    ip[8] = 64;
    ip[9] = proto;
    put32(ip + 12, src);
    put32(ip + 16, dst);
    put16(ip + 10, sum_fold(sum16(0, ip, IP_HDR)));
    nic.send_frame(tx_pkt, (uint32_t)(ETH_HDR + IP_HDR + l4_len));
}

static void send_udp(const uint8_t dst_mac[6], uint32_t src, uint32_t dst,
                     uint16_t sport, uint16_t dport, const uint8_t *payload, int plen) {
    uint8_t *udp = tx_pkt + ETH_HDR + IP_HDR;
    int len = UDP_HDR + plen;
    put16(udp, sport);
    put16(udp + 2, dport);
    put16(udp + 4, (uint32_t)len);
    put16(udp + 6, 0);
    mem_cpy(udp + UDP_HDR, payload, plen);
    uint16_t csum = l4_checksum(src, dst, PROTO_UDP, udp, len);
    put16(udp + 6, csum ? csum : 0xFFFFu); /* 0 on the wire means "no checksum" */
    send_ip(dst_mac, src, dst, PROTO_UDP, len);
}

/* ---- ARP cache --------------------------------------------------------- */

static struct {
    uint32_t ip;      /* 0 = free */
    uint32_t stamp;
    int      uses;
    uint8_t  mac[6];
} arp_tab[ARP_SLOTS];
static int arp_next;

static void arp_learn(uint32_t ip, const uint8_t mac[6], int may_add) {
    int slot = -1;
    if (!ip) return;
    for (int i = 0; i < ARP_SLOTS; i++) if (arp_tab[i].ip == ip) slot = i;
    if (slot < 0) {
        if (!may_add) return;
        slot = arp_next;
        arp_next = (arp_next + 1) % ARP_SLOTS;
    }
    arp_tab[slot].ip = ip;
    arp_tab[slot].uses = ARP_TTL_USES;
    arp_tab[slot].stamp = 0;
    (void)clock_ms(&arp_tab[slot].stamp);
    mem_cpy(arp_tab[slot].mac, mac, 6);
    if (ip == cfg.gateway_ip) mem_cpy(cfg.gw_mac, mac, 6);
}

static void arp_forget(uint32_t ip) {
    for (int i = 0; i < ARP_SLOTS; i++) if (arp_tab[i].ip == ip) arp_tab[i].ip = 0;
}

static int arp_find(uint32_t ip, uint8_t out_mac[6]) {
    for (int i = 0; i < ARP_SLOTS; i++) {
        uint32_t now;
        if (arp_tab[i].ip != ip) continue;
        if (clock_ms(&now) ? (now - arp_tab[i].stamp > ARP_TTL_MS) : (arp_tab[i].uses-- <= 0)) {
            arp_tab[i].ip = 0;
            return 0;
        }
        mem_cpy(out_mac, arp_tab[i].mac, 6);
        return 1;
    }
    return 0;
}

/* ---- receive ----------------------------------------------------------- */

/* The validated IPv4 packet most recently returned by rx_next(). */
static struct {
    uint32_t src_ip, dst_ip;
    uint16_t sport, dport;
    const uint8_t *data;
    int      len;
    uint32_t seq, ack;
    uint8_t  flags;
} rx;

static struct {
    uint32_t src_ip;
    uint16_t port;    /* 0 = free */
    uint16_t len;
    uint8_t  data[BS_NET_UDP_MAX_PAYLOAD];
} udp_q[UDP_QUEUE]; /* oldest first, no gaps */
static uint16_t udp_ports[UDP_PORTS];
static int      udp_ports_next;
static int      dhcp_busy;   /* no address is ours while DHCP is negotiating */

static void rx_arp(int n) {
    const uint8_t *a = rx_pkt + ETH_HDR;
    if (n < 42 || get16(a) != 1 || get16(a + 2) != 0x0800 || a[4] != 6 || a[5] != 4) return;
    uint16_t op = get16(a + 6);
    uint32_t spa = get32(a + 14);
    int for_us = !dhcp_busy && get32(a + 24) == cfg.local_ip;
    arp_learn(spa, a + 8, for_us);
    if (op == 1 && for_us) {
        uint8_t mac[6];
        mem_cpy(mac, a + 8, 6);
        send_arp(2, mac, spa);
    }
}

static int rx_ip(int n) {
    const uint8_t *ip = rx_pkt + ETH_HDR;
    if (n < ETH_HDR + IP_HDR) return 0;
    int ihl = (ip[0] & 0x0F) * 4;
    int total = get16(ip + 2);
    if ((ip[0] >> 4) != 4 || ihl < IP_HDR || total < ihl || total > n - ETH_HDR) return 0;
    if (sum_fold(sum16(0, ip, ihl)) != 0) return 0;
    if (get16(ip + 6) & 0x3FFFu) return 0; /* fragments are not reassembled */

    const uint8_t *l4 = ip + ihl;
    int len = total - ihl;
    rx.src_ip = get32(ip + 12);
    rx.dst_ip = get32(ip + 16);

    int broadcast = rx.dst_ip == BROADCAST_IP || rx.dst_ip == (cfg.local_ip | ~cfg.subnet_mask);
    if (!dhcp_busy && !broadcast && rx.dst_ip != cfg.local_ip) return 0;

    if (ip[9] == PROTO_UDP) {
        if (len < UDP_HDR) return 0;
        int ulen = get16(l4 + 4);
        if (ulen < UDP_HDR || ulen > len) return 0;
        if (get16(l4 + 6) && l4_checksum(rx.src_ip, rx.dst_ip, PROTO_UDP, l4, ulen) != 0) return 0;
        rx.data = l4 + UDP_HDR;
        rx.len = ulen - UDP_HDR;
    } else if (ip[9] == PROTO_TCP && !broadcast) {
        if (len < TCP_HDR) return 0;
        int hdr = (l4[12] >> 4) * 4;
        if (hdr < TCP_HDR || hdr > len) return 0;
        if (l4_checksum(rx.src_ip, rx.dst_ip, PROTO_TCP, l4, len) != 0) return 0;
        rx.seq = get32(l4 + 4);
        rx.ack = get32(l4 + 8);
        rx.flags = l4[13];
        rx.data = l4 + hdr;
        rx.len = len - hdr;
    } else {
        return 0;
    }
    rx.sport = get16(l4);
    rx.dport = get16(l4 + 2);
    return ip[9];
}

/*
 * Takes one frame from the NIC. Returns -1 if none was waiting, PROTO_UDP or
 * PROTO_TCP with `rx` filled in, or 0 if the frame needed nothing further.
 */
static int rx_next(void) {
    int n = nic.recv_frame ? nic.recv_frame(rx_pkt, sizeof(rx_pkt)) : 0;
    if (n <= 0) return -1;
    if (n > (int)sizeof(rx_pkt)) return 0;
    if (n < ETH_HDR) return 0;
    uint16_t type = get16(rx_pkt + 12);
    if (type == 0x0806) rx_arp(n);
    return type == 0x0800 ? rx_ip(n) : 0;
}

static void dhcp_background(void);

/* A packet the current caller was not waiting for: keep it if someone else is. */
static void rx_park(int proto) {
    if (proto != PROTO_UDP || !rx.dport) return;
    if (rx.dport == 68) { dhcp_background(); return; }
    int wanted = 0;
    for (int i = 0; i < UDP_PORTS; i++) if (udp_ports[i] == rx.dport) wanted = 1;
    if (!wanted || rx.len <= 0 || rx.len > BS_NET_UDP_MAX_PAYLOAD) return;
    for (int s = 0; s < UDP_QUEUE; s++) {
        if (udp_q[s].port) continue;
        udp_q[s].port = rx.dport;
        udp_q[s].src_ip = rx.src_ip;
        udp_q[s].len = (uint16_t)rx.len;
        mem_cpy(udp_q[s].data, rx.data, rx.len);
        return;
    }
}

static int ready(void) { return nic.send_frame && nic.recv_frame; }

/* ---- routing ----------------------------------------------------------- */

static int resolve_arp(uint32_t ip, uint8_t out_mac[6]) {
    if (arp_find(ip, out_mac)) return 0;
    for (int attempt = 0; attempt < 3; attempt++) {
        uint8_t bcast[6];
        deadline_t d;
        mem_set(bcast, 0xFF, 6);
        send_arp(1, bcast, ip);
        deadline_set(&d, 500);
        while (!deadline_passed(&d)) {
            int proto = rx_next();
            if (proto > 0) rx_park(proto);
            if (proto == 0 && arp_find(ip, out_mac)) return 0;
        }
    }
    return BS_NET_ERR;
}

static int route(uint32_t ip, uint8_t out_mac[6]) {
    if (!ready() || !ip) return BS_NET_ERR;
    if (ip == BROADCAST_IP || ip == (cfg.local_ip | ~cfg.subnet_mask)) {
        mem_set(out_mac, 0xFF, 6);
        return 0;
    }
    int on_link = ((ip ^ cfg.local_ip) & cfg.subnet_mask) == 0;
    return resolve_arp(on_link ? ip : cfg.gateway_ip, out_mac);
}

/* ---- DHCP -------------------------------------------------------------- */

#define DHCP_DISCOVER 1
#define DHCP_OFFER    2
#define DHCP_REQUEST  3
#define DHCP_ACK      5
#define DHCP_NAK      6

typedef struct {
    int      type;
    uint32_t ip, server, gateway, dns, mask, lease;
} dhcp_msg_t;

static uint32_t dhcp_xid;
static uint32_t dhcp_server;
static uint32_t lease_start;      /* clock at last ACK */
static uint32_t renew_last;       /* clock at last renewal request */
static int      renew_pending;

static void dhcp_send(int type, uint32_t ciaddr, uint32_t request_ip, uint32_t server) {
    static uint8_t m[300];
    uint8_t bcast[6];
    int o = 240;
    mem_set(m, 0, sizeof(m));
    m[0] = 1; m[1] = 1; m[2] = 6;
    put32(m + 4, dhcp_xid);
    m[10] = ciaddr ? 0 : 0x80; /* no address yet: ask for broadcast replies */
    put32(m + 12, ciaddr);
    mem_cpy(m + 28, cfg.mac, 6);
    put32(m + 236, 0x63825363u);
    m[o++] = 53; m[o++] = 1; m[o++] = (uint8_t)type;
    if (request_ip) { m[o++] = 50; m[o++] = 4; put32(m + o, request_ip); o += 4; }
    if (server)     { m[o++] = 54; m[o++] = 4; put32(m + o, server); o += 4; }
    m[o++] = 55; m[o++] = 4; m[o++] = 1; m[o++] = 3; m[o++] = 6; m[o++] = 51;
    m[o] = 255;
    mem_set(bcast, 0xFF, 6);
    send_udp(bcast, ciaddr, BROADCAST_IP, 68, 67, m, sizeof(m));
}

/* Parses the packet in `rx`; returns 1 if it is a reply to our transaction. */
static int dhcp_parse(dhcp_msg_t *m) {
    const uint8_t *b = rx.data;
    if (rx.dport != 68 || rx.sport != 67 || rx.len < 241) return 0;
    if (b[0] != 2 || get32(b + 4) != dhcp_xid || get32(b + 236) != 0x63825363u) return 0;
    for (int i = 0; i < 6; i++) if (b[28 + i] != cfg.mac[i]) return 0;
    m->type = 0;
    m->ip = get32(b + 16);
    m->server = m->gateway = m->dns = m->mask = m->lease = 0;
    for (int i = 240; i < rx.len && b[i] != 255;) {
        if (b[i] == 0) { i++; continue; }
        if (i + 1 >= rx.len) break;
        int opt = b[i], len = b[i + 1];
        const uint8_t *v = b + i + 2;
        i += 2 + len;
        if (i > rx.len) break;
        if (opt == 53 && len >= 1) m->type = v[0];
        if (len < 4) continue;
        if (opt == 1)  m->mask = get32(v);
        if (opt == 3)  m->gateway = get32(v);
        if (opt == 6)  m->dns = get32(v);
        if (opt == 51) m->lease = get32(v);
        if (opt == 54) m->server = get32(v);
    }
    return 1;
}

/* Sends `type` until a wanted reply arrives. Returns the reply's type, or 0. */
static int dhcp_exchange(int type, uint32_t request_ip, uint32_t server, dhcp_msg_t *m) {
    for (uint32_t attempt = 1; attempt <= 3; attempt++) {
        deadline_t d;
        dhcp_send(type, 0, request_ip, server);
        deadline_set(&d, attempt * 1000);
        while (!deadline_passed(&d)) {
            if (rx_next() != PROTO_UDP || !dhcp_parse(m)) continue;
            if (type == DHCP_DISCOVER && m->type == DHCP_OFFER && m->ip) return m->type;
            if (type == DHCP_REQUEST && (m->type == DHCP_ACK || m->type == DHCP_NAK)) return m->type;
        }
    }
    return 0;
}

static void dhcp_apply(const dhcp_msg_t *m) {
    cfg.local_ip = m->ip;
    if (m->mask) cfg.subnet_mask = m->mask;
    if (m->gateway) cfg.gateway_ip = m->gateway;
    if (m->dns) cfg.dns_ip = m->dns;
    if (m->server) dhcp_server = m->server;
    cfg.lease_seconds = m->lease;
    cfg.dhcp_bound = 1;
    renew_pending = 0;
    lease_start = 0;
    (void)clock_ms(&lease_start);
}

int bs_net_dhcp_discover(void) {
    dhcp_msg_t offer, ack;
    int ok = 0;
    if (!ready()) return BS_NET_ERR;
    dhcp_busy = 1;
    dhcp_xid = next_id();
    if (dhcp_exchange(DHCP_DISCOVER, 0, 0, &offer)) {
        uint32_t server = offer.server ? offer.server : rx.src_ip;
        if (dhcp_exchange(DHCP_REQUEST, offer.ip, server, &ack) == DHCP_ACK && ack.ip) {
            /* A server may give settings only in the offer. */
            if (!ack.mask) ack.mask = offer.mask;
            if (!ack.gateway) ack.gateway = offer.gateway;
            if (!ack.dns) ack.dns = offer.dns;
            if (!ack.server) ack.server = server;
            ok = 1;
        }
    }
    dhcp_busy = 0;
    if (!ok) return BS_NET_ERR;
    dhcp_apply(&ack);
    for (int i = 0; i < ARP_SLOTS; i++) arp_tab[i].ip = 0;
    mem_set(cfg.gw_mac, 0, 6);
    uint8_t mac[6];
    (void)resolve_arp(cfg.gateway_ip, mac);
    return 0;
}

/* Reply to a renewal, arriving while nobody is blocked on DHCP. */
static void dhcp_background(void) {
    dhcp_msg_t m;
    if (!renew_pending || !dhcp_parse(&m)) return;
    if (m.type == DHCP_ACK && m.ip == cfg.local_ip) {
        if (!m.lease) m.lease = cfg.lease_seconds;
        dhcp_apply(&m);
    } else if (m.type == DHCP_NAK) {
        renew_pending = 0;
        cfg.dhcp_bound = 0;
        net_log("[bs_net] DHCP lease refused; call bs_net_dhcp_discover\n");
    }
}

/* Asks for renewal from half the lease on, every 30 s, without blocking. */
static void dhcp_maintain(void) {
    uint32_t now, lease = cfg.lease_seconds;
    if (!cfg.dhcp_bound || !lease || lease == 0xFFFFFFFFu || !ready() || !clock_ms(&now)) return;
    if (lease > 2000000u) lease = 2000000u; /* keep below the 32-bit ms wrap */
    uint32_t age = now - lease_start;
    if (age >= lease * 1000u) {
        renew_pending = 0;
        cfg.dhcp_bound = 0;
        net_log("[bs_net] DHCP lease expired; call bs_net_dhcp_discover\n");
    } else if (age >= lease * 500u && (!renew_pending || now - renew_last >= 30000u)) {
        if (!renew_pending) dhcp_xid = next_id();
        renew_pending = 1;
        renew_last = now;
        dhcp_send(DHCP_REQUEST, cfg.local_ip, 0, 0);
    }
}

/* ---- init and poll ----------------------------------------------------- */

void bs_net_init(const bs_net_nic_ops_t *ops) {
    if (!ops) return;
    nic.send_frame = ops->send_frame;
    nic.recv_frame = ops->recv_frame;
    nic.get_mac = ops->get_mac;
    nic.log = ops->log;
    nic.now_ms = ops->now_ms;

    mem_set(&cfg, 0, sizeof(cfg));
    mem_set(arp_tab, 0, sizeof(arp_tab));
    mem_set(udp_ports, 0, sizeof(udp_ports));
    for (int i = 0; i < UDP_QUEUE; i++) udp_q[i].port = 0;
    renew_pending = 0;
    cfg.local_ip    = 0x0A00020Fu;
    cfg.gateway_ip  = 0x0A000202u;
    cfg.dns_ip      = 0x0A000203u;
    cfg.subnet_mask = 0xFFFFFF00u;
    if (nic.get_mac) nic.get_mac(cfg.mac);

    if (bs_net_dhcp_discover() == 0) {
        char ip_str[20];
        bs_net_format_ip(cfg.local_ip, ip_str);
        net_log("[bs_net] DHCP bound IP: ");
        net_log(ip_str);
        net_log("\n");
    } else {
        uint8_t mac[6];
        if (ready()) (void)resolve_arp(cfg.gateway_ip, mac);
        net_log("[bs_net] Using static fallback 10.0.2.15\n");
    }
}

const bs_net_config_t *bs_net_get_config(void) {
    return &cfg;
}

void bs_net_poll(void) {
    dhcp_maintain();
    for (int burst = 0; burst < 16; burst++) {
        int proto = rx_next();
        if (proto < 0) return;
        if (proto > 0) rx_park(proto);
    }
}

/* ---- UDP --------------------------------------------------------------- */

int bs_net_udp_send(uint32_t dst_ip, uint16_t src_port, uint16_t dst_port, const void *data, int len) {
    uint8_t mac[6];
    if (len < 0 || len > BS_NET_UDP_MAX_PAYLOAD || (len && !data)) return BS_NET_ERR_ARG;
    if (route(dst_ip, mac) != 0) return BS_NET_ERR;
    send_udp(mac, cfg.local_ip, dst_ip, src_port, dst_port, (const uint8_t *)data, len);
    return len;
}

static void udp_listen(uint16_t port) {
    for (int i = 0; i < UDP_PORTS; i++) if (udp_ports[i] == port) return;
    udp_ports[udp_ports_next] = port;
    udp_ports_next = (udp_ports_next + 1) % UDP_PORTS;
}

int bs_net_udp_recv(uint16_t listen_port, void *out_buf, int max_len, uint32_t *out_src_ip) {
    if (!listen_port || !out_buf || max_len <= 0) return 0;
    udp_listen(listen_port);
    bs_net_poll();
    for (int s = 0; s < UDP_QUEUE; s++) {
        if (udp_q[s].port != listen_port) continue;
        int len = udp_q[s].len > max_len ? max_len : udp_q[s].len;
        mem_cpy(out_buf, udp_q[s].data, len);
        if (out_src_ip) *out_src_ip = udp_q[s].src_ip;
        for (; s + 1 < UDP_QUEUE && udp_q[s + 1].port; s++) {
            udp_q[s].port = udp_q[s + 1].port;
            udp_q[s].src_ip = udp_q[s + 1].src_ip;
            udp_q[s].len = udp_q[s + 1].len;
            mem_cpy(udp_q[s].data, udp_q[s + 1].data, udp_q[s + 1].len);
        }
        udp_q[s].port = 0;
        return len;
    }
    return 0;
}

/* ---- DNS --------------------------------------------------------------- */

static int parse_ipv4(const char *s, uint32_t *out) {
    uint32_t ip = 0;
    for (int part = 0; part < 4; part++) {
        int v = 0, digits = 0;
        while (*s >= '0' && *s <= '9' && digits < 3) { v = v * 10 + (*s++ - '0'); digits++; }
        if (!digits || v > 255 || *s != (part < 3 ? '.' : '\0')) return 0;
        if (part < 3) s++;
        ip = (ip << 8) | (uint32_t)v;
    }
    *out = ip;
    return 1;
}

/* Returns the offset just past the name at `i`, or -1 if it runs off the end. */
static int dns_skip_name(const uint8_t *r, int len, int i) {
    while (i < len) {
        if (r[i] == 0) return i + 1;
        if ((r[i] & 0xC0) == 0xC0) return i + 2 <= len ? i + 2 : -1;
        if (r[i] & 0xC0) return -1;
        i += 1 + r[i];
    }
    return -1;
}

/* Reads the DNS reply in `rx`: 1 = address found, 0 = no address. */
static int dns_parse(uint32_t *out_ip) {
    const uint8_t *r = rx.data;
    int len = rx.len, i = 12;
    if (r[3] & 0x0F) return 0;
    for (int q = get16(r + 4); q > 0; q--) {
        i = dns_skip_name(r, len, i);
        if (i < 0) return 0;
        i += 4;
    }
    for (int a = get16(r + 6); a > 0; a--) {
        i = dns_skip_name(r, len, i);
        if (i < 0 || i + 10 > len) return 0;
        int type = get16(r + i), rdlen = get16(r + i + 8);
        i += 10;
        if (i + rdlen > len) return 0;
        if (type == 1 && rdlen == 4) { *out_ip = get32(r + i); return 1; }
        i += rdlen; /* CNAMEs and the like: the A record follows */
    }
    return 0;
}

int bs_net_dns_lookup(const char *hostname, uint32_t *out_ip) {
    uint8_t q[12 + 255 + 4], mac[6];
    if (!hostname || !*hostname || !out_ip) return BS_NET_ERR_ARG;
    if (parse_ipv4(hostname, out_ip)) return 0;

    int pos = 12;
    mem_set(q, 0, 12);
    for (const char *p = hostname; *p;) {
        int n = 0;
        while (p[n] && p[n] != '.') n++;
        /* 253 characters is the longest legal name; leave room for the root. */
        if (n < 1 || n > 63 || pos - 12 + 1 + n > 254) return BS_NET_ERR_ARG;
        q[pos++] = (uint8_t)n;
        mem_cpy(q + pos, p, n);
        pos += n;
        p += n;
        if (*p == '.') p++;
    }
    q[pos++] = 0;
    put16(q + pos, 1);
    put16(q + pos + 2, 1);
    pos += 4;
    uint32_t r = next_id();
    uint16_t id = (uint16_t)r, sport = (uint16_t)(49152u + ((r >> 16) & 0x3FFFu));
    put16(q, id);
    q[2] = 1; /* recursion desired */
    put16(q + 4, 1);

    if (route(cfg.dns_ip, mac) != 0) return BS_NET_ERR;
    for (int attempt = 0; attempt < 3; attempt++) {
        deadline_t d;
        send_udp(mac, cfg.local_ip, cfg.dns_ip, sport, 53, q, pos);
        deadline_set(&d, 2000);
        while (!deadline_passed(&d)) {
            int proto = rx_next();
            if (proto <= 0) continue;
            if (proto != PROTO_UDP || rx.dport != sport) { rx_park(proto); continue; }
            if (rx.sport != 53 || rx.src_ip != cfg.dns_ip || rx.len < 12) continue;
            if (get16(rx.data) != id || !(rx.data[2] & 0x80)) continue;
            return dns_parse(out_ip) ? 0 : BS_NET_ERR;
        }
    }
    arp_forget(((cfg.dns_ip ^ cfg.local_ip) & cfg.subnet_mask) ? cfg.gateway_ip : cfg.dns_ip);
    return BS_NET_ERR;
}

/* ---- TCP and HTTP ------------------------------------------------------ */

typedef struct {
    uint32_t ip;
    uint16_t sport, dport;
    uint32_t snd, rcv;   /* next sequence to send / expected from the peer */
    uint8_t  mac[6];
} tcp_t;

static void tcp_send(const tcp_t *c, uint32_t seq, uint8_t flags, const uint8_t *data, int dlen) {
    uint8_t *t = tx_pkt + ETH_HDR + IP_HDR;
    int hdr = (flags & TCP_SYN) ? TCP_HDR + 4 : TCP_HDR;
    put16(t, c->sport);
    put16(t + 2, c->dport);
    put32(t + 4, seq);
    put32(t + 8, (flags & TCP_ACK) ? c->rcv : 0);
    t[12] = (uint8_t)((hdr / 4) << 4);
    t[13] = flags;
    put16(t + 14, TCP_WINDOW);
    put32(t + 16, 0);
    if (flags & TCP_SYN) { t[20] = 2; t[21] = 4; put16(t + 22, TCP_MSS); }
    mem_cpy(t + hdr, data, dlen);
    put16(t + 16, l4_checksum(cfg.local_ip, c->ip, PROTO_TCP, t, hdr + dlen));
    send_ip(c->mac, cfg.local_ip, c->ip, PROTO_TCP, hdr + dlen);
}

/* Next segment of this connection into `rx`; 0 if none yet. */
static int tcp_recv(const tcp_t *c) {
    int proto = rx_next();
    if (proto <= 0) return 0;
    if (proto == PROTO_TCP && rx.src_ip == c->ip && rx.sport == c->dport && rx.dport == c->sport) return 1;
    rx_park(proto);
    return 0;
}

static int tcp_connect(tcp_t *c) {
    /* Ports go in sequence from a random start: picking each at random soon
     * repeats one the server still holds in TIME_WAIT. Every retry moves to the
     * next port too, because some servers ignore a reused one completely. */
    static uint32_t port;
    if (!port) port = next_id() | 1u;
    for (int attempt = 0; attempt < 4; attempt++) {
        deadline_t d;
        uint32_t iss = next_id();
        c->sport = (uint16_t)(49152u + (port++ & 0x3FFFu));
        c->rcv = 0;
        c->snd = iss + 1;
        tcp_send(c, iss, TCP_SYN, 0, 0);
        deadline_set(&d, 1000u << attempt);
        while (!deadline_passed(&d)) {
            if (!tcp_recv(c) || !(rx.flags & TCP_ACK)) continue;
            if (rx.ack != c->snd) {
                /* The server remembers an older connection on this port. Reset
                 * that one and try again at once. */
                if (rx.flags & TCP_RST) continue;
                tcp_send(c, rx.ack, TCP_RST, 0, 0);
                break;
            }
            if (rx.flags & TCP_RST) return BS_NET_ERR_CONNECT;
            if (!(rx.flags & TCP_SYN)) continue;
            c->rcv = rx.seq + 1;
            tcp_send(c, c->snd, TCP_ACK, 0, 0);
            return 0;
        }
    }
    return BS_NET_ERR_CONNECT;
}

/* Sends our FIN and gives the peer a moment to finish its half. */
static void tcp_close(tcp_t *c, int peer_done) {
    uint32_t fin = c->snd++;
    int acked = 0;
    for (int attempt = 0; attempt < 2 && !(acked && peer_done); attempt++) {
        deadline_t d;
        if (!acked) tcp_send(c, fin, TCP_FIN | TCP_ACK, 0, 0);
        deadline_set(&d, 250);
        while (!(acked && peer_done) && !deadline_passed(&d)) {
            if (!tcp_recv(c)) continue;
            if (rx.flags & TCP_RST) return;
            if ((rx.flags & TCP_ACK) && rx.ack == c->snd) acked = 1;
            if ((rx.flags & TCP_FIN) && rx.seq + (uint32_t)rx.len == c->rcv) {
                c->rcv++;
                peer_done = 1;
            }
            if (rx.len || (rx.flags & TCP_FIN)) tcp_send(c, c->snd, TCP_ACK, 0, 0);
        }
    }
}

int bs_net_http_body(const char *r, int len, int *out_status) {
    if (!r) return BS_NET_ERR;
    if (out_status) {
        int i = 0, v = 0;
        while (i < len && r[i] != ' ' && r[i] != '\n') i++;
        for (int k = 1; k <= 3; k++) {
            if (i + k >= len || r[i + k] < '0' || r[i + k] > '9') { v = 0; break; }
            v = v * 10 + (r[i + k] - '0');
        }
        *out_status = v;
    }
    for (int i = 0; i < len; i++) {
        if (r[i] != '\n') continue;
        if (i + 1 < len && r[i + 1] == '\n') return i + 2;
        if (i + 2 < len && r[i + 1] == '\r' && r[i + 2] == '\n') return i + 3;
    }
    return BS_NET_ERR;
}

/* Content-Length from the headers in r[0..body), or -1 if absent or invalid. */
static int content_length(const char *r, int body) {
    static const char key[] = "\ncontent-length:";
    for (int i = 0; i < body; i++) {
        int k = 0;
        while (key[k] && i + k < body) {
            char ch = r[i + k];
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
            if (ch != key[k]) break;
            k++;
        }
        if (key[k]) continue;
        int j = i + k, v = 0, digits = 0;
        while (j < body && (r[j] == ' ' || r[j] == '\t')) j++;
        for (; j < body && r[j] >= '0' && r[j] <= '9'; j++, digits++) {
            if (v > 100000000) return -1;
            v = v * 10 + (r[j] - '0');
        }
        return digits ? v : -1;
    }
    return -1;
}

/* Appends s, refusing bytes that could break out of the request line. */
static int req_put(uint8_t *req, int pos, const char *s, int raw) {
    for (; pos >= 0 && *s; s++) {
        if (pos >= TCP_MSS || (!raw && ((uint8_t)*s <= ' ' || *s == 127))) return -1;
        req[pos++] = (uint8_t)*s;
    }
    return pos;
}

int bs_net_http_get(const char *host, const char *path, char *out_body, int max_body) {
    static uint8_t req[TCP_MSS];
    char name[256];
    tcp_t c;
    if (!host || !path || !out_body || max_body < 1) return BS_NET_ERR_ARG;
    out_body[0] = '\0';

    int n = 0;
    uint32_t port = 80;
    for (; host[n] && host[n] != ':'; n++) {
        if (n >= (int)sizeof(name) - 1) return BS_NET_ERR_ARG;
        name[n] = host[n];
    }
    name[n] = '\0';
    if (host[n] == ':') {
        const char *p = host + n + 1;
        for (port = 0; *p >= '0' && *p <= '9' && port <= 65535; p++) port = port * 10 + (uint32_t)(*p - '0');
        if (*p || port == 0 || port > 65535) return BS_NET_ERR_ARG;
    }

    int rlen = req_put(req, 0, "GET ", 1);
    if (path[0] != '/') rlen = req_put(req, rlen, "/", 1);
    rlen = req_put(req, rlen, path, 0);
    rlen = req_put(req, rlen, " HTTP/1.0\r\nHost: ", 1);
    rlen = req_put(req, rlen, host, 0);
    rlen = req_put(req, rlen, "\r\nUser-Agent: BriansSoftwareNet/1.0\r\nConnection: close\r\n\r\n", 1);
    if (rlen < 0) return BS_NET_ERR_ARG;

    int err = bs_net_dns_lookup(name, &c.ip);
    if (err != 0) return err;
    if (route(c.ip, c.mac) != 0) return BS_NET_ERR;
    c.dport = (uint16_t)port;
    err = tcp_connect(&c);
    if (err != 0) return err;

    int total = 0, acked = 0, retries = 0, body = -1, want = -1;
    uint32_t req_seq = c.snd;
    deadline_t idle, resend;
    c.snd += (uint32_t)rlen;
    tcp_send(&c, req_seq, TCP_PSH | TCP_ACK, req, rlen);
    deadline_set(&idle, 15000);
    deadline_set(&resend, 1000);

    while (!deadline_passed(&idle)) {
        if (!acked && deadline_passed(&resend)) {
            tcp_send(&c, req_seq, TCP_PSH | TCP_ACK, req, rlen);
            deadline_set(&resend, 1000u << (retries < 3 ? ++retries : 3));
        }
        if (!tcp_recv(&c)) continue;
        if (rx.flags & TCP_RST) {
            if (rx.seq != c.rcv) continue;
            return BS_NET_ERR_RESET;
        }
        if (rx.flags & TCP_SYN) { /* our handshake ACK was lost */
            tcp_send(&c, c.snd, TCP_ACK, 0, 0);
            continue;
        }
        if (!(rx.flags & TCP_ACK)) continue;
        if (rx.ack == c.snd) acked = 1;
        if (!rx.len && !(rx.flags & TCP_FIN)) continue;

        /* Accept only what continues the stream; anything else gets a duplicate
         * ACK, which makes the peer resend from the right place. */
        int32_t skip = (int32_t)(c.rcv - rx.seq);
        int fresh = rx.len - skip;
        if (skip < 0 || fresh < 0 || (fresh == 0 && !(rx.flags & TCP_FIN))) {
            tcp_send(&c, c.snd, TCP_ACK, 0, 0);
            continue;
        }
        deadline_set(&idle, 15000);
        int room = max_body - 1 - total;
        int take = fresh < room ? fresh : room;
        mem_cpy(out_body + total, rx.data + skip, take);
        total += take;
        out_body[total] = '\0';
        c.rcv += (uint32_t)fresh;

        if (fresh > room) { /* caller's buffer is full: stop the transfer */
            tcp_send(&c, c.snd, TCP_RST | TCP_ACK, 0, 0);
            return total;
        }
        if (body < 0) {
            body = bs_net_http_body(out_body, total, 0);
            if (body >= 0) want = content_length(out_body, body);
        }
        if (rx.flags & TCP_FIN) {
            c.rcv++;
            tcp_close(&c, 1);
            if (want >= 0 && total - body < want) return BS_NET_ERR_RESET;
            return total;
        }
        tcp_send(&c, c.snd, TCP_ACK, 0, 0);
        if (want >= 0 && total - body >= want) { /* complete; no need to await FIN */
            tcp_close(&c, 0);
            return total;
        }
    }
    tcp_send(&c, c.snd, TCP_RST | TCP_ACK, 0, 0);
    return BS_NET_ERR_TIMEOUT;
}
