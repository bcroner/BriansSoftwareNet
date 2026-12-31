/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 Brian Edward Croner */
/* Bare-metal self-test. tests/run_qemu.py drives it and reads the UART. */
#include "bs_net.h"
#include "ramfb.h"
#include "uart.h"
#include "virtio_kbd.h"
#include "virtio_net.h"

#define UART_DR (*(volatile uint32_t *)0x09000000ULL)
#define UART_FR (*(volatile uint32_t *)0x09000018ULL)

void uart_putc(char c) { UART_DR = (uint32_t)(uint8_t)c; }
void uart_puts(const char *s) { while (*s) uart_putc(*s++); }
int uart_getc_nonblocking(void) { return (UART_FR & 16u) ? -1 : (int)(UART_DR & 0xFFu); }

static void put_num(uint64_t v, unsigned base) {
    char b[24];
    int i = 0;
    do { b[i++] = "0123456789abcdef"[v % base]; v /= base; } while (v);
    while (i) uart_putc(b[--i]);
}

static void result(const char *name, long v) {
    uart_puts("RESULT ");
    uart_puts(name);
    uart_putc('=');
    if (v < 0) { uart_putc('-'); v = -v; }
    put_num((uint64_t)v, 10);
    uart_putc('\n');
}

void on_fault(uint64_t esr, uint64_t elr);
void on_fault(uint64_t esr, uint64_t elr) {
    uart_puts("\nFAULT esr=0x"); put_num(esr, 16);
    uart_puts(" elr=0x"); put_num(elr, 16);
    uart_putc('\n');
}

static char body[400000];

/* The body is 'a' + i % 23, so any lost, repeated or reordered byte shows. */
static void fetch(const char *name, const char *path) {
    int status = 0, ok = 1;
    int n = bs_net_http_get("10.0.2.2:" HTTP_PORT, path, body, sizeof(body));
    int b = n > 0 ? bs_net_http_body(body, n, &status) : -1;
    if (b < 0 || status != 200) { result(name, n); return; }
    for (int i = 0; b + i < n; i++) if (body[b + i] != (char)('a' + i % 23)) ok = 0;
    result(name, ok ? n - b : -99);
}

void kmain(void);
void kmain(void) {
    uart_puts("GUEST start\n");
    ramfb_init();
    fb_clear(0x00102030);
    fb_draw_string(6, 6, "ABCDEFGHIJKLM", 0x00FFFFFF, 4);
    fb_draw_string(6, 46, "NOPQRSTUVWXYZ", 0x00FFFFFF, 4);
    fb_draw_string(6, 86, "0123456789", 0x0034C759, 4);
    fb_draw_string(6, 126, ":%-./!?,'()+=_", 0x00FF9500, 4);
    virtio_kbd_init();

    /* Twice: a second init must work on rings the first one left in use. */
    for (int i = 0; i < 2; i++) {
        if (virtio_net_init() != 0) { result("net", -1); return; }
        bs_net_nic_ops_t ops = {
            .send_frame = virtio_net_send, .recv_frame = virtio_net_recv,
            .get_mac = virtio_net_get_mac, .log = uart_puts,
        };
        bs_net_init(&ops);
    }
    const bs_net_config_t *c = bs_net_get_config();
    result("dhcp", c->dhcp_bound);
    result("lease", (long)c->lease_seconds);

    fetch("small", "/10");
    fetch("large", "/300000");
    int many = 0;
    for (int i = 0; i < 300; i++) many += bs_net_http_get("10.0.2.2:" HTTP_PORT, "/100", body, sizeof(body)) > 100;
    result("repeat", many);
    result("refused", bs_net_http_get("10.0.2.2:1", "/", body, sizeof(body)));

    char buf[64];
    uint32_t src;
    (void)bs_net_udp_recv(5555, buf, sizeof(buf), &src);
    uart_puts("READY\n");
    int keys = 0, udp = 0;
    while (keys < 6 || !udp) {
        int n = bs_net_udp_recv(5555, buf, sizeof(buf) - 1, &src);
        if (n > 0) {
            buf[n] = 0;
            udp = 1;
            uart_puts("UDP "); uart_puts(buf); uart_putc('\n');
            result("udp_send", bs_net_udp_send(src, 5555, UDP_REPLY_PORT, buf, n));
        }
        int k = virtio_kbd_poll_key();
        if (k >= 0) { keys++; uart_puts("KEY "); uart_putc((char)k); uart_putc('\n'); }
    }
    uart_puts("GUEST done\n");
}
