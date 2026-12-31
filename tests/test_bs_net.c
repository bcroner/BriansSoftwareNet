/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 Brian Edward Croner */
/*
 * Host-side tests: bs_net.c runs unmodified against a simulated Ethernet segment
 * with an ARP responder, DHCP and DNS servers and a small TCP/HTTP peer whose
 * faults (loss, reordering, forged packets) each test switches on.
 */
#include "bs_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define US      0x0A000063u /* 10.0.0.99, what the simulated DHCP server offers */
#define GW      0x0A000001u
#define DNS     0x0A000002u
#define WEB     0x5DB8D822u
#define ROGUE   0x0A0000EEu

static const uint8_t US_MAC[6] = {0x52, 0x54, 0, 1, 2, 3};
static const uint8_t PEER_MAC[6] = {0x02, 0, 0, 0, 0, 1};

/* ---- fault switches ---- */
static struct {
    int dhcp_off, dhcp_nak, dhcp_forged, dhcp_drop;
    int dns_off, dns_forged, dns_drop, dns_nxdomain, dns_garbage;
    int syn_drop, port_dead, time_wait, req_drop, reorder, dup, corrupt, rst_connect, rst_body, no_fin, cut;
    int inject_udp, inject_arp;
    uint32_t lease, mask;
} f;

static uint32_t now;
static int have_clock = 1;
static char logbuf[4096];

/* ---- frames waiting for the stack ---- */
typedef struct { int len; uint8_t b[1600]; } frame_t;
static frame_t q[256];
static int qh, qt;

/* ---- what the stack did ---- */
static int n_arp_req, n_arp_reply, n_dhcp_renew, n_syn, n_bad_csum, n_rst, n_finack;
static uint16_t last_sport, last_dns_id;
static uint16_t last_syn_port;
static uint32_t last_isn;
static char last_req[2048];
static int last_udp_len;
static uint16_t last_udp_dport;

static const char *web_body = "";
static int web_len;

static uint16_t g16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t g32(const uint8_t *p) { return (uint32_t)g16(p) << 16 | g16(p + 2); }
static void p16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void p32(uint8_t *p, uint32_t v) { p16(p, v >> 16); p16(p + 2, v); }

static uint32_t csum_add(uint32_t s, const uint8_t *p, int n) {
    for (int i = 0; i < n; i++) s += (i & 1) ? p[i] : (uint32_t)p[i] << 8;
    return s;
}
static uint16_t csum_end(uint32_t s) {
    while (s >> 16) s = (s & 0xFFFF) + (s >> 16);
    return (uint16_t)~s;
}
static uint16_t l4sum(const uint8_t *ip, const uint8_t *l4, int len) {
    return csum_end(csum_add(csum_add(ip[9] + (uint32_t)len, ip + 12, 8), l4, len));
}

static void push(const uint8_t *b, int len) {
    if (qt - qh >= 256) abort();
    q[qt % 256].len = len;
    memcpy(q[qt % 256].b, b, (size_t)len);
    qt++;
}

static void push_ip(uint32_t src, uint32_t dst, int proto, uint8_t *l4, int len, int csum_at) {
    uint8_t b[1600] = {0};
    memcpy(b, US_MAC, 6); memcpy(b + 6, PEER_MAC, 6); p16(b + 12, 0x0800);
    uint8_t *ip = b + 14;
    ip[0] = 0x45; p16(ip + 2, (uint32_t)(20 + len)); ip[8] = 64; ip[9] = (uint8_t)proto;
    p32(ip + 12, src); p32(ip + 16, dst); p16(ip + 10, csum_end(csum_add(0, ip, 20)));
    memcpy(ip + 20, l4, (size_t)len);
    p16(ip + 20 + csum_at, 0);
    p16(ip + 20 + csum_at, l4sum(ip, ip + 20, len));
    push(b, 34 + len < 60 ? 60 : 34 + len); /* Ethernet pads short frames */
}

static void push_udp(uint32_t src, uint32_t dst, uint16_t sp, uint16_t dp, const void *d, int n) {
    uint8_t u[1500];
    p16(u, sp); p16(u + 2, dp); p16(u + 4, (uint32_t)(8 + n)); memcpy(u + 8, d, (size_t)n);
    push_ip(src, dst, 17, u, 8 + n, 6);
}

static void push_arp(int op, uint32_t spa, uint32_t tpa) {
    uint8_t b[60] = {0};
    memcpy(b, US_MAC, 6); memcpy(b + 6, PEER_MAC, 6); p16(b + 12, 0x0806);
    p16(b + 14, 1); p16(b + 16, 0x0800); b[18] = 6; b[19] = 4; p16(b + 20, (uint32_t)op);
    memcpy(b + 22, PEER_MAC, 6); p32(b + 28, spa); memcpy(b + 32, US_MAC, 6); p32(b + 38, tpa);
    push(b, 60);
}

/* ---- simulated DHCP ---- */
static void dhcp_reply(const uint8_t *m, int type, uint32_t xid, uint32_t ip, uint32_t src) {
    uint8_t r[300] = {0};
    int o = 240;
    r[0] = 2; r[1] = 1; r[2] = 6; p32(r + 4, xid); p32(r + 16, ip);
    memcpy(r + 28, m + 28, 6); p32(r + 236, 0x63825363);
    r[o++] = 53; r[o++] = 1; r[o++] = (uint8_t)type;
    r[o++] = 0; /* pad option */
    r[o++] = 1; r[o++] = 4; p32(r + o, f.mask ? f.mask : 0xFFFFFF00u); o += 4;
    r[o++] = 3; r[o++] = 4; p32(r + o, GW); o += 4;
    r[o++] = 6; r[o++] = 4; p32(r + o, DNS); o += 4;
    r[o++] = 51; r[o++] = 4; p32(r + o, f.lease ? f.lease : 3600); o += 4;
    r[o++] = 54; r[o++] = 4; p32(r + o, src); o += 4;
    r[o] = 255;
    push_udp(src, 0xFFFFFFFFu, 67, 68, r, 300);
}

static void on_dhcp(const uint8_t *m) {
    int type = m[242];
    if (type == 3 && g32(m + 12)) n_dhcp_renew++;
    if (f.dhcp_off) return;
    if (f.dhcp_drop > 0) { f.dhcp_drop--; return; }
    if (f.dhcp_forged) dhcp_reply(m, type == 1 ? 2 : 5, 0xBAD, ROGUE, ROGUE);
    if (type == 1) dhcp_reply(m, 2, g32(m + 4), US, GW);
    if (type == 3) dhcp_reply(m, f.dhcp_nak ? 6 : 5, g32(m + 4), f.dhcp_nak ? 0 : US, GW);
}

/* ---- simulated DNS ---- */
static void on_dns(uint16_t sport, const uint8_t *d, int n) {
    uint8_t r[600];
    last_dns_id = g16(d);
    if (f.dns_off) return;
    if (f.dns_drop > 0) { f.dns_drop--; return; }
    memcpy(r, d, (size_t)n);
    r[2] = 0x81; r[3] = f.dns_nxdomain ? 0x83 : 0x80;
    if (f.dns_nxdomain) { push_udp(DNS, US, 53, sport, r, n); return; }
    int o = n;
    p16(r + 6, 2);
    /* CNAME first, then the address. */
    p16(r + o, 0xC00C); p16(r + o + 2, 5); p16(r + o + 4, 1); p32(r + o + 6, 60);
    p16(r + o + 10, 4); memcpy(r + o + 12, "\1a\300\014", 4); o += 16;
    p16(r + o, 0xC00C); p16(r + o + 2, 1); p16(r + o + 4, 1); p32(r + o + 6, 60);
    p16(r + o + 10, 4); p32(r + o + 12, WEB); o += 16;
    if (f.dns_forged) {
        uint8_t bad[600];
        memcpy(bad, r, (size_t)o); p32(bad + o - 4, ROGUE);
        push_udp(ROGUE, US, 53, sport, bad, o);          /* wrong server */
        p16(bad, (uint32_t)g16(bad) ^ 0x5555u);
        push_udp(DNS, US, 53, sport, bad, o);            /* wrong ID */
    }
    if (f.dns_garbage) { memset(r + 12, 0x3F, (size_t)o - 12); }
    push_udp(DNS, US, 53, sport, r, o);
}

/* ---- simulated TCP server ---- */
static uint32_t web_ip = WEB; /* whichever address the client dialled */
static struct { uint32_t iss, rcv; uint16_t port, dport; int got_req, sent, fin_sent; } t;

static void tcp_out(uint32_t seq, int flags, const char *d, int n) {
    uint8_t s[1500] = {0};
    p16(s, t.dport); p16(s + 2, t.port); p32(s + 4, seq); p32(s + 8, t.rcv);
    s[12] = 0x50; s[13] = (uint8_t)flags; p16(s + 14, 65000);
    if (n) memcpy(s + 20, d, (size_t)n);
    push_ip(web_ip, US, 6, s, 20 + n, 16);
}

static void send_from(int off) {
    int seg = 1000, n = web_len - off;
    if (f.cut && off + n > f.cut) n = f.cut - off;
    int first_qt = qt;
    while (n > 0) {
        int k = n < seg ? n : seg;
        tcp_out(t.iss + 1 + (uint32_t)off, 0x18, web_body + off, k);
        off += k; n -= k;
        if (f.dup) tcp_out(t.iss + 1 + (uint32_t)(off - k), 0x18, web_body + off - k, k);
    }
    if (f.reorder && qt - first_qt >= 3) {
        frame_t tmp = q[(first_qt + 1) % 256];
        q[(first_qt + 1) % 256] = q[(first_qt + 2) % 256];
        q[(first_qt + 2) % 256] = tmp;
        f.reorder = 0;
    }
    if (f.corrupt && qt - first_qt >= 2) { q[(first_qt + 1) % 256].b[100] ^= 0xFF; f.corrupt = 0; }
    if (f.rst_body) tcp_out(t.iss + 1 + (uint32_t)off, 0x14, 0, 0);
    else if (!f.no_fin) { tcp_out(t.iss + 1 + (uint32_t)off, 0x11, 0, 0); t.fin_sent = 1; }
    t.sent = off;
}

static void on_tcp(const uint8_t *s, int n) {
    int hdr = (s[12] >> 4) * 4, flags = s[13], dl = n - hdr;
    uint32_t seq = g32(s + 4), ack = g32(s + 8);
    if (flags & 4) { n_rst++; if (f.time_wait && seq == t.rcv) f.time_wait = 0; return; }
    if (flags & 2) {
        n_syn++;
        if (f.syn_drop > 0) { f.syn_drop--; return; }
        if (f.port_dead && (last_syn_port == 0 || last_syn_port == g16(s))) { last_syn_port = g16(s); return; }
        if (f.time_wait) { /* still remembers an old connection on this port */
            memset(&t, 0, sizeof(t));
            t.port = g16(s); t.dport = g16(s + 2); t.rcv = seq - 5000;
            tcp_out(777, 0x10, 0, 0);
            return;
        }
        last_sport = g16(s); last_isn = seq;
        memset(&t, 0, sizeof(t));
        t.port = g16(s); t.dport = g16(s + 2); t.iss = 0xFFFFFE00u; /* wraps mid-body */
        t.rcv = seq + 1;
        if (f.rst_connect) { tcp_out(0, 0x14, 0, 0); return; }
        tcp_out(t.iss, 0x12, 0, 0);
        return;
    }
    if (dl > 0 && seq == t.rcv) {
        if (f.req_drop > 0) { f.req_drop--; return; }
        memcpy(last_req, s + hdr, (size_t)dl); last_req[dl] = 0;
        t.rcv += (uint32_t)dl; t.got_req = 1;
        send_from(0);
        return;
    }
    if (flags & 1) { n_finack++; t.rcv = seq + 1; tcp_out(t.iss + 1 + (uint32_t)t.sent + (uint32_t)t.fin_sent, 0x10, 0, 0); return; }
    /* Go-back-N on a duplicate ACK once everything in flight was consumed. */
    if (t.got_req && qh == qt && !f.rst_body) {
        int acked = (int)(ack - (t.iss + 1));
        if (acked < t.sent) send_from(acked);
    }
}

/* ---- NIC ops ---- */
static int nic_send(const void *frame, uint32_t len) {
    const uint8_t *b = frame;
    if (len > 1514) { printf("oversized frame\n"); exit(1); }
    if (g16(b + 12) == 0x0806) {
        if (g16(b + 20) == 1) { n_arp_req++; push_arp(2, g32(b + 38), g32(b + 28)); }
        else n_arp_reply++;
        return (int)len;
    }
    const uint8_t *ip = b + 14, *l4 = ip + 20;
    int n = g16(ip + 2) - 20;
    if (csum_end(csum_add(0, ip, 20)) || l4sum(ip, l4, n)) n_bad_csum++;
    if (f.inject_arp) { f.inject_arp--; push_arp(1, GW, US); }
    if (f.inject_udp) { f.inject_udp--; push_udp(GW, US, 9, 5555, "hello", 5); }
    if (ip[9] == 6) { web_ip = g32(ip + 16); on_tcp(l4, n); }
    if (ip[9] == 17) {
        last_udp_len = n - 8; last_udp_dport = g16(l4 + 2);
        if (last_udp_dport == 67) on_dhcp(l4 + 8);
        if (last_udp_dport == 53) on_dns(g16(l4), l4 + 8, n - 8);
    }
    return (int)len;
}

static int nic_recv(void *out, uint32_t max) {
    if (qh == qt) { now++; return 0; }
    frame_t *fr = &q[qh++ % 256];
    int n = fr->len < (int)max ? fr->len : (int)max;
    memcpy(out, fr->b, (size_t)n);
    return n;
}
static void nic_mac(uint8_t m[6]) { memcpy(m, US_MAC, 6); }
static void nic_log(const char *s) { strncat(logbuf, s, sizeof(logbuf) - strlen(logbuf) - 1); }
static uint32_t nic_now(void) { return now; }

/* ---- tests ---- */
static int failures, checks;
#define CHECK(c) do { checks++; if (!(c)) { failures++; printf("  FAIL %s:%d  %s\n", __func__, __LINE__, #c); } } while (0)

static void boot(void) {
    qh = qt = 0; logbuf[0] = 0;
    bs_net_nic_ops_t ops = { .send_frame = nic_send, .recv_frame = nic_recv, .get_mac = nic_mac, .log = nic_log };
    if (have_clock) ops.now_ms = nic_now;
    bs_net_init(&ops);
}
static void reset(void) { memset(&f, 0, sizeof(f)); boot(); }

static char page[40000];
static void make_page(int body_len, int with_length) {
    int n = with_length
        ? sprintf(page, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n", body_len)
        : sprintf(page, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n");
    for (int i = 0; i < body_len; i++) page[n + i] = (char)('a' + i % 23);
    web_body = page; web_len = n + body_len;
}
static char out[50000];
static int get(void) { memset(out, 0x7E, sizeof(out)); return bs_net_http_get("example.com", "/x", out, sizeof(out)); }
static int intact(int n) { return n == web_len && !memcmp(out, page, (size_t)n) && out[n] == 0; }

static void test_format_ip(void) {
    char b[16];
    bs_net_format_ip(0xFFFFFFFFu, b); CHECK(!strcmp(b, "255.255.255.255"));
    bs_net_format_ip(0x0A00020Fu, b); CHECK(!strcmp(b, "10.0.2.15"));
    bs_net_format_ip(0x64650900u, b); CHECK(!strcmp(b, "100.101.9.0"));
}

static void test_dhcp(void) {
    const bs_net_config_t *c = bs_net_get_config();
    reset();
    CHECK(c->dhcp_bound && c->local_ip == US && c->gateway_ip == GW && c->dns_ip == DNS);
    CHECK(c->subnet_mask == 0xFFFFFF00u && c->lease_seconds == 3600);
    CHECK(!memcmp(c->gw_mac, PEER_MAC, 6));
    CHECK(strstr(logbuf, "DHCP bound IP: 10.0.0.99"));

    memset(&f, 0, sizeof(f)); f.dhcp_forged = 1; boot();   /* wrong transaction ID */
    CHECK(c->local_ip == US);
    memset(&f, 0, sizeof(f)); f.dhcp_drop = 2; boot();     /* lost packets */
    CHECK(c->dhcp_bound && c->local_ip == US);
    memset(&f, 0, sizeof(f)); f.dhcp_nak = 1; boot();      /* refused */
    CHECK(!c->dhcp_bound && c->local_ip == 0x0A00020Fu);
    memset(&f, 0, sizeof(f)); f.dhcp_off = 1; boot();      /* no server */
    CHECK(!c->dhcp_bound && strstr(logbuf, "static fallback"));
}

static void test_dhcp_renew(void) {
    const bs_net_config_t *c = bs_net_get_config();
    memset(&f, 0, sizeof(f)); f.lease = 600; boot();
    n_dhcp_renew = 0;
    now += 200 * 1000; bs_net_poll(); CHECK(n_dhcp_renew == 0);
    now += 150 * 1000; bs_net_poll(); CHECK(n_dhcp_renew == 1);
    now += 500 * 1000; bs_net_poll(); CHECK(c->dhcp_bound); /* clock restarted */
    f.dhcp_off = 1;
    now += 601 * 1000; bs_net_poll(); CHECK(!c->dhcp_bound && strstr(logbuf, "expired"));
}

static void test_dns(void) {
    uint32_t ip = 0;
    reset();
    CHECK(bs_net_dns_lookup("example.com", &ip) == 0 && ip == WEB);
    uint16_t id1 = last_dns_id;
    CHECK(bs_net_dns_lookup("example.com.", &ip) == 0 && last_dns_id != id1);
    f.dns_drop = 1; ip = 0; CHECK(bs_net_dns_lookup("example.com", &ip) == 0 && ip == WEB);
    f.dns_forged = 1; ip = 0; CHECK(bs_net_dns_lookup("example.com", &ip) == 0 && ip == WEB); f.dns_forged = 0;
    f.dns_nxdomain = 1; CHECK(bs_net_dns_lookup("nope.test", &ip) < 0); f.dns_nxdomain = 0;
    f.dns_garbage = 1; CHECK(bs_net_dns_lookup("example.com", &ip) < 0); f.dns_garbage = 0;
    f.dns_off = 1; CHECK(bs_net_dns_lookup("example.com", &ip) < 0);
    CHECK(bs_net_dns_lookup("192.168.1.20", &ip) == 0 && ip == 0xC0A80114u);
}

static void test_dns_bad_names(void) {
    uint32_t ip;
    char big[2000];
    reset();
    memset(big, 'a', sizeof(big)); big[sizeof(big) - 1] = 0;
    CHECK(bs_net_dns_lookup(big, &ip) < 0);                       /* 1999-byte label */
    for (int i = 5; i < 1999; i += 6) big[i] = '.';
    CHECK(bs_net_dns_lookup(big, &ip) < 0);                       /* legal labels, name too long */
    CHECK(bs_net_dns_lookup("a..b", &ip) < 0);
    CHECK(bs_net_dns_lookup("", &ip) < 0);
    big[253] = 0; for (int i = 0; i < 253; i++) big[i] = i % 50 == 49 ? '.' : 'a';
    CHECK(bs_net_dns_lookup(big, &ip) == 0);                      /* 253 is the legal maximum */
}

static void test_http_basic(void) {
    int n, st = 0;
    reset(); make_page(20000, 1);
    n = get(); CHECK(intact(n));
    CHECK(strstr(last_req, "GET /x HTTP/1.0\r\nHost: example.com\r\n") == last_req);
    int b = bs_net_http_body(out, n, &st);
    CHECK(st == 200 && b > 0 && n - b == 20000);
    uint16_t p1 = last_sport; uint32_t isn = last_isn;
    n = get(); CHECK(intact(n));
    CHECK(last_sport != p1 && last_isn != isn);  /* must not collide with TIME_WAIT */
    make_page(3000, 0); n = get(); CHECK(intact(n));
    CHECK(bs_net_http_get("10.0.0.1:8080", "", out, sizeof(out)) == web_len);
    CHECK(t.dport == 8080 && strstr(last_req, "GET / HTTP/1.0") && strstr(last_req, "Host: 10.0.0.1:8080"));
}

static void test_http_faults(void) {
    reset(); make_page(8000, 1);
    f.reorder = 1;  CHECK(intact(get()));
    f.dup = 1;      CHECK(intact(get())); f.dup = 0;
    f.corrupt = 1;  CHECK(intact(get()));
    f.syn_drop = 2; CHECK(intact(get()));
    f.req_drop = 2; CHECK(intact(get()));
    f.time_wait = 1; uint32_t t0 = now;
    CHECK(intact(get()) && now - t0 < 500); /* recovers at once, not by timeout */
    f.port_dead = 1; last_syn_port = 0; CHECK(intact(get())); f.port_dead = 0; /* port ignored */
    f.no_fin = 1;   CHECK(intact(get())); /* Content-Length alone ends it */
    make_page(8000, 0);
                    CHECK(get() == BS_NET_ERR_TIMEOUT); f.no_fin = 0;
    f.rst_connect = 1; CHECK(get() == BS_NET_ERR_CONNECT); f.rst_connect = 0;
    f.rst_body = 1; CHECK(get() == BS_NET_ERR_RESET); f.rst_body = 0;
    make_page(8000, 1);
    f.cut = 3000;   CHECK(get() == BS_NET_ERR_RESET); /* closed before Content-Length */
}

static void test_http_limits(void) {
    static char path[3000];
    reset(); make_page(5000, 1);
    memset(out, 0x7E, sizeof(out));
    CHECK(bs_net_http_get("example.com", "/", out, 100) == 99 && out[99] == 0 && out[100] == 0x7E);
    CHECK(!memcmp(out, page, 99));
    CHECK(bs_net_http_get("example.com", "/", out, 0) < 0);
    memset(path, 'p', sizeof(path) - 1);
    CHECK(bs_net_http_get("example.com", path, out, sizeof(out)) == BS_NET_ERR_ARG);
    path[1000] = 0; CHECK(bs_net_http_get("example.com", path, out, sizeof(out)) == web_len);
    CHECK(bs_net_http_get("example.com", "/a\r\nX: y", out, sizeof(out)) == BS_NET_ERR_ARG);
    CHECK(bs_net_http_get("example.com:99999", "/", out, sizeof(out)) == BS_NET_ERR_ARG);
}

static void test_udp(void) {
    char b[2000]; uint32_t src = 0;
    reset();
    CHECK(bs_net_udp_recv(5555, b, sizeof(b), &src) == 0);
    push_udp(GW, US, 9, 5555, "hello", 5);
    CHECK(bs_net_udp_recv(5555, b, sizeof(b), &src) == 5 && !memcmp(b, "hello", 5) && src == GW);
    push_udp(GW, US, 9, 5555, "hello", 5);
    CHECK(bs_net_udp_recv(5555, b, 3, &src) == 3);
    push_arp(1, GW, US); n_arp_reply = 0; push_udp(GW, US, 9, 5555, "after", 5);
    CHECK(bs_net_udp_recv(5555, b, sizeof(b), 0) == 5 && n_arp_reply == 1);
    push_udp(GW, US, 9, 7000, "other", 5);
    CHECK(bs_net_udp_recv(5555, b, sizeof(b), 0) == 0);
    push_udp(GW, US + 1, 9, 5555, "stray", 5);     /* addressed to another host */
    CHECK(bs_net_udp_recv(5555, b, sizeof(b), 0) == 0);

    CHECK(bs_net_udp_send(GW, 5555, 6000, "abc", 3) == 3 && last_udp_len == 3 && last_udp_dport == 6000);
    CHECK(bs_net_udp_send(GW, 1, 2, b, 1472) == 1472);
    CHECK(bs_net_udp_send(GW, 1, 2, b, 1473) < 0);
    CHECK(bs_net_udp_send(GW, 1, 2, b, -1) < 0);
}

/* A datagram whose header claims more bytes than the frame carries. */
static void test_udp_forged_length(void) {
    char b[4000]; uint8_t fr[60] = {0};
    reset();
    (void)bs_net_udp_recv(5555, b, sizeof(b), 0);
    memcpy(fr, US_MAC, 6); p16(fr + 12, 0x0800);
    uint8_t *ip = fr + 14;
    ip[0] = 0x45; p16(ip + 2, 46); ip[8] = 64; ip[9] = 17; p32(ip + 12, GW); p32(ip + 16, US);
    p16(ip + 10, csum_end(csum_add(0, ip, 20)));
    p16(ip + 20, 9); p16(ip + 22, 5555); p16(ip + 24, 3000);
    push(fr, 60);
    CHECK(bs_net_udp_recv(5555, b, sizeof(b), 0) == 0);
}

static void test_traffic_while_blocked(void) {
    char b[64];
    reset(); make_page(2000, 1);
    (void)bs_net_udp_recv(5555, b, sizeof(b), 0);
    n_arp_reply = 0; f.inject_udp = 3; f.inject_arp = 1;
    CHECK(intact(get()));
    CHECK(n_arp_reply == 1);
    for (int i = 0; i < 3; i++) CHECK(bs_net_udp_recv(5555, b, sizeof(b), 0) == 5);
    CHECK(bs_net_udp_recv(5555, b, sizeof(b), 0) == 0);
}

static void test_arp_cache(void) {
    reset(); n_arp_req = 0;
    for (int i = 0; i < 10; i++) (void)bs_net_udp_send(GW, 1, 2, "x", 1);
    CHECK(n_arp_req == 0);
    now += 61000; (void)bs_net_udp_send(GW, 1, 2, "x", 1);
    CHECK(n_arp_req == 1);
}

static void test_subnet_mask(void) {
    memset(&f, 0, sizeof(f)); f.mask = 0xFFFF0000u; boot(); n_arp_req = 0;
    (void)bs_net_udp_send(0x0A00FF05u, 1, 2, "x", 1); /* on-link under /16, not /24 */
    CHECK(n_arp_req == 1);
}

static void test_no_nic(void) {
    uint32_t ip; char b[16];
    bs_net_nic_ops_t ops = {0};
    bs_net_init(&ops); bs_net_poll();
    CHECK(bs_net_dns_lookup("a.b", &ip) < 0);
    CHECK(bs_net_udp_recv(1, b, 16, 0) == 0);
    CHECK(bs_net_udp_send(GW, 1, 2, "x", 1) < 0);
}

/* Random and mutated frames; the sanitizers are the assertion. */
static void test_fuzz(void) {
    char b[1600]; uint8_t fr[1600]; uint32_t ip;
    srand(1); reset(); make_page(3000, 1);
    (void)bs_net_udp_recv(5555, b, sizeof(b), 0);
    for (int i = 0; i < 200000; i++) {
        qh = qt = 0;
        push_udp(DNS, US, (uint16_t)(i & 1 ? 53 : 67), (uint16_t)(i & 2 ? 5555 : 68), page, rand() % 400);
        frame_t *x = &q[0];
        for (int k = rand() % 6; k > 0; k--) x->b[12 + rand() % 40] = (uint8_t)rand();
        if (i % 4 == 0) x->len = rand() % 80;
        (void)bs_net_udp_recv(5555, b, sizeof(b), 0);
    }
    for (int i = 0; i < 3000; i++) { /* mutate live DNS and TCP exchanges */
        qh = qt = 0;
        int len = 60 + rand() % 200;
        for (int k = 0; k < len; k++) fr[k] = (uint8_t)rand();
        push(fr, len);
        f.dns_garbage = i % 3 == 0; f.corrupt = i & 1; f.dup = i & 2;
        (void)bs_net_dns_lookup("example.com", &ip);
        if (i % 20 == 0) (void)get();
    }
    CHECK(1);
}

int main(int argc, char **argv) {
    static const struct { const char *name; void (*fn)(void); } T[] = {
#define T(n) { #n, test_##n }
        T(format_ip), T(dhcp), T(dhcp_renew), T(dns), T(dns_bad_names), T(http_basic), T(http_faults),
        T(http_limits), T(udp), T(udp_forged_length), T(traffic_while_blocked), T(arp_cache),
        T(subnet_mask), T(no_nic), T(fuzz),
    };
    for (unsigned i = 0; i < sizeof(T) / sizeof(T[0]); i++) {
        if (argc > 1 && strcmp(argv[1], T[i].name)) continue;
        int before = failures;
        T[i].fn();
        printf("%-4s %s\n", failures == before ? "ok" : "FAIL", T[i].name);
        fflush(stdout);
    }
    /* Clock-less builds count polls instead; the basics must still work. */
    if (argc == 1) {
        have_clock = 0;
        reset(); make_page(9000, 1);
        f.reorder = 1; CHECK(intact(get()));
        f.dns_drop = 1; f.syn_drop = 1; CHECK(intact(get()));
        printf("%-4s without_clock\n", failures ? "FAIL" : "ok");
    }
    CHECK(n_bad_csum == 0);
    printf("%d checks, %d failed\n", checks, failures);
    return failures != 0;
}
