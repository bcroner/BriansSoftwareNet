/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 Brian Edward Croner */
#ifndef BS_NET_H
#define BS_NET_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * BriansSoftwareNet: a small polling IPv4 stack (ARP, DHCP, DNS, UDP, HTTP GET).
 * No libc, no heap, no interrupts. Not reentrant: call it from one thread.
 * All IPv4 addresses in this API are host-order uint32_t (10.0.2.15 == 0x0A00020F).
 */

/* Every failing call returns one of these (all negative). */
#define BS_NET_ERR         (-1) /* DNS, DHCP or ARP failure                     */
#define BS_NET_ERR_CONNECT (-2) /* TCP connection refused or never answered     */
#define BS_NET_ERR_TIMEOUT (-3) /* connected, but the response never completed  */
#define BS_NET_ERR_RESET   (-4) /* peer reset the connection mid-response       */
#define BS_NET_ERR_ARG     (-5) /* bad argument: name, path or size             */

#define BS_NET_UDP_MAX_PAYLOAD 1472

typedef struct {
    /* Transmit one Ethernet frame (no FCS). */
    int  (*send_frame)(const void *frame, uint32_t len);
    /* Non-blocking receive. Returns the frame length, or 0 if none is waiting. */
    int  (*recv_frame)(void *out_buf, uint32_t max_len);
    void (*get_mac)(uint8_t mac[6]);
    /* Optional. */
    void (*log)(const char *msg);
    /*
     * Optional free-running millisecond clock (may wrap). If NULL, freestanding
     * AArch64 builds use the ARM generic timer; other builds count polls instead,
     * and do not renew DHCP leases.
     */
    uint32_t (*now_ms)(void);
} bs_net_nic_ops_t;

typedef struct {
    uint32_t local_ip;
    uint32_t gateway_ip;
    uint32_t dns_ip;
    uint8_t  mac[6];
    uint8_t  gw_mac[6];
    int      dhcp_bound;
    uint32_t subnet_mask;
    uint32_t lease_seconds; /* 0 if unknown, 0xFFFFFFFF if infinite */
} bs_net_config_t;

/* Runs DHCP; falls back to QEMU's static 10.0.2.15/24 if no server answers. */
void bs_net_init(const bs_net_nic_ops_t *ops);

/* Call often. Answers ARP, queues UDP for bs_net_udp_recv, renews the lease. */
void bs_net_poll(void);

const bs_net_config_t *bs_net_get_config(void);

/* Blocking. 0 on success; on failure the current configuration is untouched. */
int  bs_net_dhcp_discover(void);

/* Blocking. Accepts a name or a dotted quad. 0 on success. */
int  bs_net_dns_lookup(const char *hostname, uint32_t *out_ip);

/*
 * Blocking HTTP/1.0 GET over plain TCP. `host` may be "name", "1.2.3.4" or
 * "either:port". out_body receives the whole response, status line and headers
 * included, NUL-terminated. Returns its length or a BS_NET_ERR_* code.
 * A response larger than max_body - 1 is cut to fit and max_body - 1 returned.
 */
int  bs_net_http_get(const char *host, const char *path, char *out_body, int max_body);

/*
 * Locate the body inside a bs_net_http_get response. Returns its offset, or
 * BS_NET_ERR if the headers are incomplete. out_status may be NULL.
 */
int  bs_net_http_body(const char *response, int len, int *out_status);

/* Returns len, or a BS_NET_ERR_* code. len is limited to BS_NET_UDP_MAX_PAYLOAD. */
int  bs_net_udp_send(uint32_t dst_ip, uint16_t src_port, uint16_t dst_port, const void *data, int len);

/*
 * Non-blocking. Returns the payload length (cut to max_len), or 0 if nothing is
 * waiting. The first call for a port starts listening on it; from then on, up to
 * 4 datagrams are held while other calls are running.
 */
int  bs_net_udp_recv(uint16_t listen_port, void *out_buf, int max_len, uint32_t *out_src_ip);

/* buf must hold at least 16 bytes. */
void bs_net_format_ip(uint32_t ip, char *buf);

#ifdef __cplusplus
}
#endif

#endif
