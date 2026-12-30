#ifndef BS_NET_H
#define BS_NET_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int  (*send_frame)(const void *frame, uint32_t len);
    int  (*recv_frame)(void *out_buf, uint32_t max_len);
    void (*get_mac)(uint8_t mac[6]);
    void (*log)(const char *msg);
} bs_net_nic_ops_t;

typedef struct {
    uint32_t local_ip;
    uint32_t gateway_ip;
    uint32_t dns_ip;
    uint8_t  mac[6];
    uint8_t  gw_mac[6];
    int      dhcp_bound;
} bs_net_config_t;

void bs_net_init(const bs_net_nic_ops_t *ops);
void bs_net_poll(void);
const bs_net_config_t *bs_net_get_config(void);
int  bs_net_dhcp_discover(void);
int  bs_net_dns_lookup(const char *hostname, uint32_t *out_ip);
int  bs_net_http_get(const char *host, const char *path, char *out_body, int max_body);
int  bs_net_udp_send(uint32_t dst_ip, uint16_t src_port, uint16_t dst_port, const void *data, int len);
int  bs_net_udp_recv(uint16_t listen_port, void *out_buf, int max_len, uint32_t *out_src_ip);
void bs_net_format_ip(uint32_t ip, char *buf);

#ifdef __cplusplus
}
#endif

#endif
