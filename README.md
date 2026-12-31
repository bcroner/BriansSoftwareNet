# BriansSoftwareNet

The network stack and QEMU `virt` drivers shared by the Brian's Software operating systems. Plain C with no libc, no heap and no interrupts: compile the files straight into a kernel, or into a hosted simulator.

| File | What it does |
|---|---|
| `src/bs_net.c` | ARP, DHCP with lease renewal, DNS, UDP, HTTP/1.0 GET over TCP. Portable. |
| `drivers/virtio_net.c` | VirtIO network card (AArch64, legacy and modern MMIO) |
| `drivers/virtio_kbd.c` | VirtIO keyboard, US layout with Shift |
| `drivers/ramfb.c` | 396×484 framebuffer at `0x42000000`, rectangles and a 5×7 font |

The drivers need the kernel to provide `uart_puts` (`include/uart.h`).

## Use

```c
#include "bs_net.h"
#include "uart.h"
#include "virtio_net.h"

if (virtio_net_init() == 0) {
    bs_net_nic_ops_t ops = {
        .send_frame = virtio_net_send,
        .recv_frame = virtio_net_recv,
        .get_mac    = virtio_net_get_mac,
        .log        = uart_puts,
    };
    bs_net_init(&ops);          /* DHCP, or static 10.0.2.15 if nobody answers */
}

static char page[8192];
int status, n = bs_net_http_get("example.com", "/", page, sizeof(page));
if (n > 0) {
    int body = bs_net_http_body(page, n, &status);   /* page includes the headers */
}

for (;;) bs_net_poll();         /* answers ARP, queues UDP, renews the lease */
```

`include/bs_net.h` documents every call and error code. To use another network card, supply your own `send_frame`, `recv_frame` and `get_mac`.

**Time.** Timeouts are in real milliseconds when there is a clock: `ops.now_ms` if you set it, otherwise the ARM generic timer on freestanding AArch64. Without either, the stack counts polls and does not renew leases.

## Build

```sh
aarch64-elf-gcc -O2 -ffreestanding -fno-builtin -nostdlib \
    -mgeneral-regs-only -mstrict-align \
    -I BriansSoftwareNet/include -T linker.ld boot.S kernel.c \
    BriansSoftwareNet/src/bs_net.c BriansSoftwareNet/drivers/*.c -o kernel.elf
```

**Use `-mgeneral-regs-only` and `-mstrict-align` for your kernel's own files.** Until a kernel enables SIMD (`CPACR_EL1.FPEN`) and the MMU, a SIMD register copy or an unaligned load is a fatal exception, and GCC emits both for ordinary struct copies. With no exception vectors installed, that looks like a silent hang. The library protects its own files when built with GCC and `-ffreestanding`; Clang needs the flags.

## Test

```sh
make test-host   # simulated network with loss, reordering and forged packets, under ASan/UBSan
make test-qemu   # boots the real drivers on emulated hardware, at -O0, -O2 and -O3
```

`test-qemu` needs `qemu-system-aarch64` and an AArch64 GCC: `brew install qemu aarch64-elf-gcc`, or `apt install qemu-system-arm gcc-aarch64-linux-gnu`.

## Limits

- No TLS, so no `https://`. Plain HTTP can be read and altered by anyone on the path.
- One blocking TCP connection at a time, client only. HTTP redirects are returned, not followed.
- IPv4 only. IP fragments are dropped.
- Port numbers, sequence numbers and DNS IDs vary but are not cryptographically random.
- Four UDP datagrams are held while the stack is busy; more are dropped.
- `virtio_net` and `virtio_kbd` assume memory is identity-mapped and cache-coherent with the device, as under QEMU.

## License

Copyright (C) 2026 Brian Edward Croner

Licensed under the GNU Affero General Public License, version 3 or (at your option) any later version. See [LICENSE](LICENSE). It comes with no warranty.
