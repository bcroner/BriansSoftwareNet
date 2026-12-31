#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Brian Edward Croner
"""Boot the drivers and stack on emulated AArch64 hardware and check the results.

Needs qemu-system-aarch64 and aarch64-elf-gcc (Homebrew) or aarch64-linux-gnu-gcc (apt).
"""
import http.server
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        n = int(self.path.strip("/") or 0)
        body = bytes(97 + i % 23 for i in range(n))
        self.send_response(200)
        if n != 10:  # one response without Content-Length, ended by FIN alone
            self.send_header("Content-Length", str(n))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def check_screen(path):
    """Every glyph drawn must have lit some pixels: a blank cell is a missing glyph."""
    data = path.read_bytes()
    magic, size, _, pix = data.split(b"\n", 3)
    w, h = map(int, size.split())
    if magic != b"P6" or (w, h) != (396, 484):
        return f"unexpected screen {magic} {w}x{h}"
    bg = bytes((0x10, 0x20, 0x30))
    for y, text in ((6, "ABCDEFGHIJKLM"), (46, "NOPQRSTUVWXYZ"), (86, "0123456789"), (126, ":%-./!?,'()+=_")):
        for i, ch in enumerate(text):
            cell = [pix[3 * (yy * w + xx):][:3] for yy in range(y, y + 28) for xx in range(6 + i * 24, 26 + i * 24)]
            if all(p == bg for p in cell):
                return f"glyph {ch!r} is blank"
    return None


def run(cc, opt, legacy, http_port):
    name = f"{opt} {'legacy' if legacy else 'modern'} virtio"
    host_udp = free_udp_port()
    reply = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    reply.bind(("127.0.0.1", 0))
    reply.settimeout(5)
    elf = BUILD / "guest.elf"
    subprocess.run([
        cc, opt, "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin", "-nostdlib", "-static",
        "-mgeneral-regs-only", "-mstrict-align",  # the guest itself; the library must not need them
        "-Iinclude", f'-DHTTP_PORT="{http_port}"', f"-DUDP_REPLY_PORT={reply.getsockname()[1]}",
        "-c", "tests/guest/main.c", "-o", str(BUILD / "main.o")], cwd=ROOT, check=True)
    subprocess.run([
        cc, opt, "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin", "-nostdlib", "-static",
        "-Wl,--no-warn-rwx-segments", "-Wl,--build-id=none", "-Iinclude", "-T", "tests/guest/linker.ld",
        "tests/guest/boot.S", str(BUILD / "main.o"), "src/bs_net.c", "drivers/ramfb.c",
        "drivers/virtio_kbd.c", "drivers/virtio_net.c", "-o", str(elf)], cwd=ROOT, check=True)

    log, mon, shot = BUILD / "uart.log", BUILD / "mon.sock", BUILD / "screen.ppm"
    for p in (log, mon, shot):
        p.unlink(missing_ok=True)
    qemu = subprocess.Popen([
        "qemu-system-aarch64", "-M", "virt", "-cpu", "cortex-a53", "-m", "128M", "-display", "none",
        "-global", f"virtio-mmio.force-legacy={'true' if legacy else 'false'}",
        "-serial", f"file:{log}", "-monitor", f"unix:{mon},server,nowait",
        "-device", "ramfb", "-device", "virtio-keyboard-device",
        "-netdev", f"user,id=n0,hostfwd=udp:127.0.0.1:{host_udp}-:5555",
        "-device", "virtio-net-device,netdev=n0", "-kernel", str(elf)],
        stderr=subprocess.PIPE, text=True)

    def text():
        return log.read_text(errors="replace") if log.exists() else ""

    def wait_for(s, secs):
        end = time.time() + secs
        while s not in text():
            if time.time() > end or qemu.poll() is not None or "FAULT" in text():
                return s in text()
            time.sleep(0.05)
        return True

    errors = []
    try:
        if not wait_for("READY", 90):
            errors.append("never became ready")
        else:
            m = socket.socket(socket.AF_UNIX)
            m.connect(str(mon))
            m.sendall(f"screendump {shot}\n".encode())
            time.sleep(1)
            problem = check_screen(shot) if shot.exists() else "no screenshot"
            if problem:
                errors.append(problem)
            reply.sendto(b"ping", ("127.0.0.1", host_udp))
            try:
                if reply.recv(100) != b"ping":
                    errors.append("wrong UDP reply")
            except socket.timeout:
                errors.append("no UDP reply")
            for k in ("up", "z", "shift-a", "5", "esc", "spc"):
                m.sendall(f"sendkey {k}\n".encode())
                time.sleep(0.3)
            if not wait_for("GUEST done", 20):
                errors.append("did not finish")
    finally:
        qemu.kill()
        qemu.wait()
    out = text()
    want = ["RESULT dhcp=1", "RESULT lease=86400", "RESULT small=10", "RESULT large=300000", "RESULT repeat=300",
            "RESULT refused=-2", "UDP ping", "RESULT udp_send=4", "KEY w\nKEY z\nKEY A\nKEY 5\nKEY q\nKEY  "]
    errors += [f"missing {w!r}" for w in want if w not in out]
    if "FAULT" in out:
        errors.append(out[out.index("FAULT"):].split("\n")[0])
    print(f"{'FAIL' if errors else 'ok  '} {name}")
    if errors:
        print("  " + "\n  ".join(errors) + "\n--- uart ---\n" + out)
    return not errors


def main():
    cc = os.environ.get("CROSS_CC") or next(
        (c for c in ("aarch64-elf-gcc", "aarch64-linux-gnu-gcc") if shutil.which(c)), None)
    if not cc or not shutil.which("qemu-system-aarch64"):
        sys.exit("needs an AArch64 GCC and qemu-system-aarch64")
    BUILD.mkdir(exist_ok=True)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    results = [run(cc, opt, legacy, srv.server_port) for opt in ("-O0", "-O2", "-O3") for legacy in (True, False)]
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
