/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* Copyright (C) 2026 Brian Edward Croner */
/* FP/SIMD may be trapped and the MMU off: no q registers, no unaligned access. */
#if defined(__aarch64__) && defined(__GNUC__) && !defined(__clang__) && !__STDC_HOSTED__
#pragma GCC target("general-regs-only", "strict-align")
#endif

#include "virtio_kbd.h"
#include "uart.h"
#include <stdint.h>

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

#define QSIZE 16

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

struct virtio_input_event {
    uint16_t type;
    uint16_t code;
    uint32_t value;
} __attribute__((packed));

static uintptr_t kbd_base = 0;
static uint16_t last_used_idx = 0;
static int shift_down = 0;

/* US layout, indexed by Linux input key code. 0 = not a character key. */
static const char keymap[58] =
    "\0" "q" "1234567890-=" "\b" " " "qwertyuiop[]" "\r" "\0" "asdfghjkl;'`" "\0"
    "\\" "zxcvbnm,./" "\0" "*" "\0" " ";
static const char keymap_shift[58] =
    "\0" "q" "!@#$%^&*()_+" "\b" " " "QWERTYUIOP{}" "\r" "\0" "ASDFGHJKL:\"~" "\0"
    "|" "ZXCVBNM<>?" "\0" "*" "\0" " ";

#define KEY_LEFTSHIFT  42
#define KEY_RIGHTSHIFT 54
#define KEY_UP         103
#define KEY_DOWN       108

/* Legacy v1 contiguous queue layout (4096-aligned) + v2 compatible */
static struct {
    struct virtq_desc  desc[QSIZE];
    volatile struct virtq_avail avail;
    uint8_t pad[4096 - (sizeof(struct virtq_desc) * QSIZE + sizeof(struct virtq_avail))];
    volatile struct virtq_used used;
} __attribute__((aligned(4096))) vq;

static volatile struct virtio_input_event events[QSIZE] __attribute__((aligned(16)));

static inline uint32_t mmio_read32(uintptr_t addr) {
    return *(volatile uint32_t *)addr;
}

static inline void mmio_write32(uintptr_t addr, uint32_t val) {
    *(volatile uint32_t *)addr = val;
}

void virtio_kbd_init(void) {
    uint32_t ver = 0;
    kbd_base = 0;
    last_used_idx = 0;
    shift_down = 0;
    for (int i = 0; i < VIRTIO_MMIO_SLOTS; i++) {
        uintptr_t base = VIRTIO_MMIO_BASE + (uintptr_t)i * VIRTIO_MMIO_STRIDE;
        if (mmio_read32(base + REG_MAGIC) == 0x74726976u &&
            mmio_read32(base + REG_DEVICE_ID) == 18u) {
            kbd_base = base;
            ver = mmio_read32(base + REG_VERSION);
            break;
        }
    }
    if (!kbd_base) {
        uart_puts("[virtio-kbd] ERROR: device ID 18 not found\n");
        return;
    }

    mmio_write32(kbd_base + REG_STATUS, 0);
    mmio_write32(kbd_base + REG_STATUS, 1 | 2); /* ACKNOWLEDGE | DRIVER */

    vq.avail.idx = 0;
    vq.used.idx = 0;

    if (ver == 1) {
        mmio_write32(kbd_base + REG_GUEST_PAGE_SIZE, 4096);
        mmio_write32(kbd_base + REG_QUEUE_SEL, 0);
        mmio_write32(kbd_base + REG_QUEUE_NUM, QSIZE);
        mmio_write32(kbd_base + REG_QUEUE_ALIGN, 4096);
        mmio_write32(kbd_base + REG_QUEUE_PFN, (uint32_t)((uintptr_t)&vq >> 12));
    } else {
        /* Negotiate VIRTIO_F_VERSION_1 (bit 32 -> word 1 bit 0) */
        mmio_write32(kbd_base + REG_DRV_FEAT_SEL, 0);
        mmio_write32(kbd_base + REG_DRV_FEAT, 0);
        mmio_write32(kbd_base + REG_DRV_FEAT_SEL, 1);
        mmio_write32(kbd_base + REG_DRV_FEAT, 1);

        mmio_write32(kbd_base + REG_STATUS, 1 | 2 | 8); /* FEATURES_OK */
        if (!(mmio_read32(kbd_base + REG_STATUS) & 8)) {
            uart_puts("[virtio-kbd] ERROR: FEATURES_OK rejected\n");
            kbd_base = 0;
            return;
        }

        mmio_write32(kbd_base + REG_QUEUE_SEL, 0);
        mmio_write32(kbd_base + REG_QUEUE_NUM, QSIZE);

        uint64_t d_addr = (uint64_t)(uintptr_t)&vq.desc[0];
        uint64_t a_addr = (uint64_t)(uintptr_t)&vq.avail;
        uint64_t u_addr = (uint64_t)(uintptr_t)&vq.used;

        mmio_write32(kbd_base + REG_QUEUE_DESC_LOW, (uint32_t)d_addr);
        mmio_write32(kbd_base + REG_QUEUE_DESC_HI,  (uint32_t)(d_addr >> 32));
        mmio_write32(kbd_base + REG_QUEUE_DRV_LOW,  (uint32_t)a_addr);
        mmio_write32(kbd_base + REG_QUEUE_DRV_HI,   (uint32_t)(a_addr >> 32));
        mmio_write32(kbd_base + REG_QUEUE_DEV_LOW,  (uint32_t)u_addr);
        mmio_write32(kbd_base + REG_QUEUE_DEV_HI,   (uint32_t)(u_addr >> 32));
        mmio_write32(kbd_base + REG_QUEUE_READY, 1);
    }

    for (uint16_t i = 0; i < QSIZE; i++) {
        vq.desc[i].addr  = (uint64_t)(uintptr_t)&events[i];
        vq.desc[i].len   = sizeof(struct virtio_input_event);
        vq.desc[i].flags = 2; /* VIRTQ_DESC_F_WRITE */
        vq.desc[i].next  = 0;
        vq.avail.ring[i] = i;
    }
    __asm__ volatile("dsb sy" ::: "memory");
    vq.avail.idx = QSIZE;
    __asm__ volatile("dsb sy" ::: "memory");

    mmio_write32(kbd_base + REG_STATUS, (ver == 1) ? (1 | 2 | 4) : (1 | 2 | 8 | 4));
    mmio_write32(kbd_base + REG_QUEUE_NOTIFY, 0);
    uart_puts("[virtio-kbd] Ready! Click QEMU window and press Space / Up / Down / W / S\n");
}

/* Takes one event off the queue. Returns 0 if there was none. */
static int next_event(uint16_t *type, uint16_t *code, uint32_t *val) {
    __asm__ volatile("dsb sy" ::: "memory");
    if (last_used_idx == vq.used.idx) return 0;

    uint32_t id = vq.used.ring[last_used_idx % QSIZE].id;
    last_used_idx++;
    *type = 0;
    if (id >= QSIZE) return 1;
    *type = events[id].type;
    *code = events[id].code;
    *val  = events[id].value;

    vq.avail.ring[vq.avail.idx % QSIZE] = (uint16_t)id;
    __asm__ volatile("dsb sy" ::: "memory");
    vq.avail.idx++;
    __asm__ volatile("dsb sy" ::: "memory");
    mmio_write32(kbd_base + REG_QUEUE_NOTIFY, 0);

    uint32_t isr = mmio_read32(kbd_base + REG_INT_STATUS);
    if (isr) mmio_write32(kbd_base + REG_INT_ACK, isr);
    return 1;
}

int virtio_kbd_poll_key(void) {
    uint16_t type = 0, code = 0;
    uint32_t val = 0;
    if (!kbd_base) return -1;

    /* Skip releases, repeats and sync events rather than reporting "no key". */
    while (next_event(&type, &code, &val)) {
        if (type != 1) continue;
        if (code == KEY_LEFTSHIFT || code == KEY_RIGHTSHIFT) {
            shift_down = val != 0;
            continue;
        }
        if (val != 1) continue;
        if (code == KEY_UP) return 'w';
        if (code == KEY_DOWN) return 's';
        if (code < sizeof(keymap)) {
            char c = shift_down ? keymap_shift[code] : keymap[code];
            if (c) return c;
        }
    }
    return -1;
}
