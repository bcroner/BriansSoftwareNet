/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 Brian Edward Croner */
/* FP/SIMD may be trapped and the MMU off: no q registers, no unaligned access. */
#if defined(__aarch64__) && defined(__GNUC__) && !defined(__clang__) && !__STDC_HOSTED__
#pragma GCC target("general-regs-only", "strict-align")
#endif

#include "virtio_net.h"
#include "uart.h"

#define VIRTIO_MMIO_BASE    0x0a000000ULL
#define VIRTIO_MMIO_STRIDE  0x200ULL
#define VIRTIO_MMIO_SLOTS   32

#define REG_MAGIC           0x000
#define REG_VERSION         0x004
#define REG_DEVICE_ID       0x008
#define REG_DEV_FEAT        0x010
#define REG_DEV_FEAT_SEL    0x014
#define REG_DRV_FEAT        0x020
#define REG_DRV_FEAT_SEL    0x024
#define REG_GUEST_PAGE_SIZE 0x028
#define REG_QUEUE_SEL       0x030
#define REG_QUEUE_NUM_MAX   0x034
#define REG_QUEUE_NUM       0x038
#define REG_QUEUE_ALIGN     0x03c
#define REG_QUEUE_PFN       0x040
#define REG_QUEUE_READY     0x044
#define REG_QUEUE_NOTIFY    0x050
#define REG_INT_STATUS      0x060
#define REG_INT_ACK         0x064
#define REG_STATUS          0x070
#define REG_QUEUE_DESC_LOW  0x080
#define REG_QUEUE_DESC_HI   0x084
#define REG_QUEUE_DRV_LOW   0x090
#define REG_QUEUE_DRV_HI    0x094
#define REG_QUEUE_DEV_LOW   0x0a0
#define REG_QUEUE_DEV_HI    0x0a4
#define REG_CONFIG          0x100

#define QSIZE 16
#define PKT_BUF_SIZE 2048

struct virtq_desc {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
} __attribute__((packed));

struct virtq_avail {
    uint16_t flags;
    uint16_t idx;
    uint16_t ring[QSIZE];
} __attribute__((packed));

struct virtq_used_elem {
    uint32_t id;
    uint32_t len;
} __attribute__((packed));

struct virtq_used {
    uint16_t flags;
    uint16_t idx;
    struct virtq_used_elem ring[QSIZE];
} __attribute__((packed));

typedef struct {
    struct virtq_desc  desc[QSIZE];
    volatile struct virtq_avail avail;
    uint8_t pad[4096 - (sizeof(struct virtq_desc) * QSIZE + sizeof(struct virtq_avail))];
    volatile struct virtq_used used;
} __attribute__((aligned(4096))) virtq_t;

static uintptr_t net_base = 0;
static uint32_t  net_ver  = 0;
static uint32_t  net_hdr_len = 10;
static uint8_t   mac_addr[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};

static virtq_t rxq;
static virtq_t txq;
static uint16_t rx_last_used = 0;
static uint16_t tx_last_used = 0;
static uint16_t tx_next_desc = 0;

static uint8_t rx_bufs[QSIZE][PKT_BUF_SIZE] __attribute__((aligned(16)));
static uint8_t tx_bufs[QSIZE][PKT_BUF_SIZE] __attribute__((aligned(16)));

static inline uint32_t mmio_r32(uintptr_t a) { return *(volatile uint32_t *)a; }
static inline void     mmio_w32(uintptr_t a, uint32_t v) { *(volatile uint32_t *)a = v; }
static inline uint8_t  mmio_r8(uintptr_t a)  { return *(volatile uint8_t *)a; }

static void copy_bytes(uint8_t *d, const uint8_t *s, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        d[i] = s[i];
        __asm__ volatile(""); /* keep this a loop: there is no memcpy to call */
    }
}

static int setup_queue(uint32_t idx, virtq_t *q) {
    mmio_w32(net_base + REG_QUEUE_SEL, idx);
    if (mmio_r32(net_base + REG_QUEUE_NUM_MAX) < QSIZE) return -1;
    q->avail.flags = 0;
    q->avail.idx = 0;
    q->used.flags = 0;
    q->used.idx = 0;
    mmio_w32(net_base + REG_QUEUE_NUM, QSIZE);
    if (net_ver == 1) {
        mmio_w32(net_base + REG_QUEUE_ALIGN, 4096);
        mmio_w32(net_base + REG_QUEUE_PFN, (uint32_t)((uintptr_t)q >> 12));
    } else {
        uint64_t d = (uint64_t)(uintptr_t)&q->desc[0];
        uint64_t a = (uint64_t)(uintptr_t)&q->avail;
        uint64_t u = (uint64_t)(uintptr_t)&q->used;
        mmio_w32(net_base + REG_QUEUE_DESC_LOW, (uint32_t)d);
        mmio_w32(net_base + REG_QUEUE_DESC_HI,  (uint32_t)(d >> 32));
        mmio_w32(net_base + REG_QUEUE_DRV_LOW,  (uint32_t)a);
        mmio_w32(net_base + REG_QUEUE_DRV_HI,   (uint32_t)(a >> 32));
        mmio_w32(net_base + REG_QUEUE_DEV_LOW,  (uint32_t)u);
        mmio_w32(net_base + REG_QUEUE_DEV_HI,   (uint32_t)(u >> 32));
        mmio_w32(net_base + REG_QUEUE_READY, 1);
    }
    return 0;
}

int virtio_net_init(void) {
    net_base = 0;
    rx_last_used = tx_last_used = tx_next_desc = 0;
    for (int i = 0; i < VIRTIO_MMIO_SLOTS; i++) {
        uintptr_t base = VIRTIO_MMIO_BASE + (uintptr_t)i * VIRTIO_MMIO_STRIDE;
        if (mmio_r32(base + REG_MAGIC) == 0x74726976u &&
            mmio_r32(base + REG_DEVICE_ID) == 1u) {
            net_base = base;
            net_ver  = mmio_r32(base + REG_VERSION);
            break;
        }
    }
    if (!net_base) {
        uart_puts("[virtio-net] No VirtIO-Net device found\n");
        return -1;
    }

    mmio_w32(net_base + REG_STATUS, 0);
    mmio_w32(net_base + REG_STATUS, 1 | 2);

    if (net_ver == 1) {
        mmio_w32(net_base + REG_GUEST_PAGE_SIZE, 4096);
        uint32_t f0 = mmio_r32(net_base + REG_DEV_FEAT);
        mmio_w32(net_base + REG_DRV_FEAT, f0 & (1u << 5));
        if (f0 & (1u << 5)) {
            for (int i = 0; i < 6; i++) mac_addr[i] = mmio_r8(net_base + REG_CONFIG + (uintptr_t)i);
        }
        net_hdr_len = 10; /* Legacy VirtIO-Net header is 10 bytes */
    } else {
        mmio_w32(net_base + REG_DEV_FEAT_SEL, 0);
        uint32_t f0 = mmio_r32(net_base + REG_DEV_FEAT);
        mmio_w32(net_base + REG_DRV_FEAT_SEL, 0);
        mmio_w32(net_base + REG_DRV_FEAT, f0 & (1u << 5));
        mmio_w32(net_base + REG_DRV_FEAT_SEL, 1);
        mmio_w32(net_base + REG_DRV_FEAT, 1u); /* VIRTIO_F_VERSION_1 */

        mmio_w32(net_base + REG_STATUS, 1 | 2 | 8);
        if (!(mmio_r32(net_base + REG_STATUS) & 8)) {
            uart_puts("[virtio-net] FEATURES_OK failed\n");
            net_base = 0;
            return -1;
        }
        if (f0 & (1u << 5)) {
            for (int i = 0; i < 6; i++) mac_addr[i] = mmio_r8(net_base + REG_CONFIG + (uintptr_t)i);
        }
        net_hdr_len = 12; /* Modern VirtIO 1.0 header is 12 bytes */
    }

    if (setup_queue(0, &rxq) != 0 || setup_queue(1, &txq) != 0) {
        uart_puts("[virtio-net] Queue setup failed\n");
        mmio_w32(net_base + REG_STATUS, 128); /* FAILED */
        net_base = 0;
        return -1;
    }

    for (uint16_t i = 0; i < QSIZE; i++) {
        rxq.desc[i].addr  = (uint64_t)(uintptr_t)&rx_bufs[i][0];
        rxq.desc[i].len   = PKT_BUF_SIZE;
        rxq.desc[i].flags = 2; /* VIRTQ_DESC_F_WRITE */
        rxq.desc[i].next  = 0;
        rxq.avail.ring[i] = i;
    }
    __asm__ volatile("dsb sy" ::: "memory");
    rxq.avail.idx = QSIZE;
    __asm__ volatile("dsb sy" ::: "memory");

    mmio_w32(net_base + REG_STATUS, (net_ver == 1) ? (1 | 2 | 4) : (1 | 2 | 8 | 4));
    mmio_w32(net_base + REG_QUEUE_NOTIFY, 0);
    uart_puts("[virtio-net] Link UP (VirtIO-Net MMIO)\n");
    return 0;
}

void virtio_net_get_mac(uint8_t mac[6]) {
    for (int i = 0; i < 6; i++) mac[i] = mac_addr[i];
}

int virtio_net_send(const void *frame, uint32_t len) {
    if (!net_base || len > PKT_BUF_SIZE - net_hdr_len) return -1;

    /* After a timeout the device may still own every descriptor. */
    __asm__ volatile("dsb sy" ::: "memory");
    tx_last_used = txq.used.idx;
    if ((uint16_t)(tx_next_desc - tx_last_used) >= QSIZE) return -1;

    uint16_t d_idx = tx_next_desc % QSIZE;
    tx_next_desc++;

    uint8_t *buf = &tx_bufs[d_idx][0];
    for (uint32_t i = 0; i < net_hdr_len; i++) {
        buf[i] = 0;
        __asm__ volatile("");
    }
    copy_bytes(buf + net_hdr_len, (const uint8_t *)frame, len);

    txq.desc[d_idx].addr  = (uint64_t)(uintptr_t)buf;
    txq.desc[d_idx].len   = net_hdr_len + len;
    txq.desc[d_idx].flags = 0;
    txq.desc[d_idx].next  = 0;

    txq.avail.ring[txq.avail.idx % QSIZE] = d_idx;
    __asm__ volatile("dsb sy" ::: "memory");
    txq.avail.idx++;
    __asm__ volatile("dsb sy" ::: "memory");
    mmio_w32(net_base + REG_QUEUE_NOTIFY, 1);

    for (volatile int spin = 0; spin < 2000000; spin++) {
        __asm__ volatile("dsb sy" ::: "memory");
        if (txq.used.idx == tx_next_desc) {
            uint32_t isr = mmio_r32(net_base + REG_INT_STATUS);
            if (isr) mmio_w32(net_base + REG_INT_ACK, isr);
            return (int)len;
        }
    }
    uart_puts("[virtio-net] WARN: TX completion timeout\n");
    return (int)len;
}

int virtio_net_recv(void *out_buf, uint32_t max_len) {
    if (!net_base) return 0;
    __asm__ volatile("dsb sy" ::: "memory");
    if (rx_last_used == rxq.used.idx) return 0;

    uint16_t u_slot = rx_last_used % QSIZE;
    uint32_t id     = rxq.used.ring[u_slot].id;
    uint32_t total  = rxq.used.ring[u_slot].len;

    if (id >= QSIZE) { /* the device broke the protocol; drop the entry */
        rx_last_used++;
        return 0;
    }
    if (total > PKT_BUF_SIZE) total = PKT_BUF_SIZE;

    int copied = 0;
    if (total > net_hdr_len) {
        uint32_t payload_len = total - net_hdr_len;
        if (payload_len > max_len) payload_len = max_len;
        copy_bytes((uint8_t *)out_buf, &rx_bufs[id][net_hdr_len], payload_len);
        copied = (int)payload_len;
    }

    rxq.desc[id].addr  = (uint64_t)(uintptr_t)&rx_bufs[id][0];
    rxq.desc[id].len   = PKT_BUF_SIZE;
    rxq.desc[id].flags = 2;
    rxq.desc[id].next  = 0;

    rxq.avail.ring[rxq.avail.idx % QSIZE] = (uint16_t)id;
    __asm__ volatile("dsb sy" ::: "memory");
    rxq.avail.idx++;
    rx_last_used++;
    __asm__ volatile("dsb sy" ::: "memory");
    mmio_w32(net_base + REG_QUEUE_NOTIFY, 0);

    uint32_t isr = mmio_r32(net_base + REG_INT_STATUS);
    if (isr) mmio_w32(net_base + REG_INT_ACK, isr);

    return copied;
}
