#!/usr/bin/env python3
"""Smoke test for the FXPAK USB protocol v2 (see src/USB_PROTOCOL_V2.md).

Requires pyserial (pip install pyserial) for a serial PORT.

PORT may also be pipe:BASE to test snes9x-emunwa's emulated device (SNES9X_FXPAK_PIPE=BASE):
the host writes BASE.in, reads BASE.out, and sends BREAK through BASE.ctl.

  usbv2test.py PORT                       basic checks: hello, region sets, reads, errors, exit
  usbv2test.py PORT --watch ADDR K N      also register a watcher on counter byte ADDR (hex FXPAK
                                          address) firing when (b & (2^K-1)) == N, reading 16 bytes
                                          of WRAM at $F50000, and print events for --seconds
  usbv2test.py PORT --exe                 also install an NMI exec routine at $2C00 that counts
                                          frames at $2DF0, check it runs once per frame, and remove
                                          it. A game must be running, past the hook hold-off (10 s
                                          after reset by default).
"""
import argparse
import os
import select
import struct
import sys
import time


class PipePort:
    """The subset of serial.Serial used here, over snes9x-emunwa's FXPAK pipes."""

    def __init__(self, base, timeout=0.05):
        self.timeout = timeout
        self.ctl = base + ".ctl"
        # the emulator always holds the read end of .in, and opens the write
        # end of .out once a reader exists
        self.r = os.open(base + ".out", os.O_RDONLY | os.O_NONBLOCK)
        self.w = os.open(base + ".in", os.O_WRONLY)
        self.buf = b""

    def _fill(self, wait):
        r, _, _ = select.select([self.r], [], [], wait)
        if not r:
            return
        try:
            d = os.read(self.r, 65536)
        except BlockingIOError:
            return
        if not d:
            # no writer yet: the emulator retries opening it every few ms
            time.sleep(min(wait, 0.005))
        self.buf += d

    @property
    def in_waiting(self):
        self._fill(0)
        return len(self.buf)

    def read(self, n):
        end = time.monotonic() + self.timeout
        while not self.buf and time.monotonic() < end:
            self._fill(max(0.0, end - time.monotonic()))
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def write(self, data):
        view = memoryview(data)
        while view:
            n = os.write(self.w, view)
            view = view[n:]

    def _ctl(self, line):
        fd = os.open(self.ctl, os.O_WRONLY | os.O_NONBLOCK)
        try:
            os.write(fd, line.encode() + b"\n")
        finally:
            os.close(fd)

    def send_break(self, duration):
        self._ctl("break on")
        time.sleep(duration)
        self._ctl("break off")

    def reset_output_buffer(self):
        pass

    def reset_input_buffer(self):
        while self.in_waiting:
            self.buf = b""


def open_port(port):
    if port.startswith("pipe:"):
        return PipePort(port[len("pipe:"):])
    import serial
    return serial.Serial(port, timeout=0.05)


class Session:
    def __init__(self, port):
        self.s = open_port(port)
        self.seq = 0
        self.buf = b""

    def read_bytes(self, n, timeout=2.0):
        end = time.monotonic() + timeout
        while len(self.buf) < n:
            if time.monotonic() > end:
                raise TimeoutError(f"wanted {n} bytes, have {len(self.buf)}")
            self.buf += self.s.read(max(1, self.s.in_waiting))
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def enter(self):
        nonce = os.urandom(4)
        self.s.reset_output_buffer()
        self.s.send_break(0.05)
        self.s.reset_input_buffer()
        block = bytearray(512)
        block[0:4] = b"USBA"
        block[4] = 0x10
        block[7] = 1
        block[8:12] = nonce
        self.s.write(block)
        # discard until the hello frame with our nonce
        want = bytes([0x01, 0xFF, 0x00, 16, 0]) + nonce
        end = time.monotonic() + 1.0
        while want not in self.buf:
            if time.monotonic() > end:
                if b"USBA" in self.buf:
                    raise RuntimeError("firmware answered in legacy framing: no v2 support")
                raise TimeoutError("no hello")
            self.buf += self.s.read(max(1, self.s.in_waiting))
        self.buf = self.buf[self.buf.index(want):]
        op, seq, status, payload = self.frame()
        return payload

    def frame(self, timeout=2.0):
        op, seq, status, length = struct.unpack("<BBBH", self.read_bytes(5, timeout))
        return op, seq, status, self.read_bytes(length, timeout)

    def send(self, op, payload=b""):
        seq = self.seq
        self.seq = (self.seq + 1) & 0xFF
        self.s.write(struct.pack("<BBH", op, seq, len(payload)) + payload)
        return seq

    def call(self, op, payload=b""):
        seq = self.send(op, payload)
        while True:
            rop, rseq, status, data = self.frame()
            if rop & 0x80:
                print(f"  (event during call: op={rop:02x} seq={rseq} {data[:3].hex()})")
                continue
            assert (rop, rseq) == (op & 0x7F, seq), f"response op={rop:02x} seq={rseq}, want {op:02x} {seq}"
            return status, data


def region(addr, size):
    return struct.pack("<I", addr | ((size & 0xFF) << 24))


def check(name, cond):
    print(("ok   " if cond else "FAIL ") + name)
    if not cond:
        check.failed = True


check.failed = False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("port")
    ap.add_argument("--watch", nargs=3, metavar=("ADDR", "K", "N"))
    ap.add_argument("--seconds", type=float, default=5)
    ap.add_argument("--exe", action="store_true")
    args = ap.parse_args()

    s = Session(args.port)
    hello = s.enter()
    ver, max_sets, max_watchers, state = hello[4], hello[5], hello[6], hello[7]
    pool, fwver = struct.unpack_from("<HI", hello, 8)
    print(f"v{ver} sets={max_sets} watchers={max_watchers} pool={pool} state={state:02x} fw={fwver:08x}")

    st, data = s.call(0x01, b"\x01\x02\x03\x04")
    check("hello in session", st == 0 and data[:4] == b"\x01\x02\x03\x04")

    st, data = s.call(0x10, bytes([0, 2]) + region(0xF50000, 16) + region(0xE00000, 0))
    check("define set 0", st == 0 and data == struct.pack("<H", 272))
    st, data = s.call(0x20, b"\x00")
    check("read set 0", st == 0 and len(data) == 272)
    st, data2 = s.call(0x21, region(0xF50000, 16))
    check("inline read matches", st == 0 and len(data2) == 16)

    # pipelined reads: all responses come back in order
    t0 = time.monotonic()
    seqs = [s.send(0x20, b"\x00") for _ in range(100)]
    for q in seqs:
        rop, rseq, st, d = s.frame()
        while rop & 0x80:
            rop, rseq, st, d = s.frame()
        assert rseq == q and st == 0 and len(d) == 272
    dt = time.monotonic() - t0
    check(f"100 pipelined reads of 272 bytes in {dt * 1000:.0f} ms ({100 * 277 / dt / 1024:.0f} KiB/s)", True)

    # round-trip latency of one small request at a time
    t0 = time.monotonic()
    for _ in range(50):
        st, d = s.call(0x21, region(0xF50000, 16))
    dt = time.monotonic() - t0
    check(f"50 sequential 16-byte reads: {dt / 50 * 1000:.2f} ms per round trip", st == 0)

    # bulk throughput: pipelined 15 x 256-byte inline reads (3840 bytes each)
    regions = b"".join(region(0xE00000 + i * 256, 0) for i in range(15))
    t0 = time.monotonic()
    seqs = [s.send(0x2F, regions) for _ in range(64)]
    got = 0
    for q in seqs:
        rop, rseq, st, d = s.frame()
        while rop & 0x80:
            rop, rseq, st, d = s.frame()
        assert rseq == q and st == 0 and len(d) == 3840
        got += len(d)
    dt = time.monotonic() - t0
    check(f"bulk read {got // 1024} KiB in {dt * 1000:.0f} ms ({got / dt / 1024:.0f} KiB/s)", True)

    st, _ = s.call(0x11, b"\x07")
    check("free undefined set -> ID_NOT_FOUND", st == 0x08)
    st, _ = s.call(0x55)
    check("unknown opcode -> BAD_OPCODE", st == 0x02)
    st, data = s.call(0x02, b"\x02")
    check("auto-save follow config", st == 0)

    # CMD space
    st, data = s.call(0x50, struct.pack("<HH", 0x2A00, 1024))
    check("read CMD space $2A00-$2DFF", st == 0 and len(data) == 1024)
    st, _ = s.call(0x50, struct.pack("<HH", 0x2A00, 0))
    check("CMD read size 0 -> BAD_ARGUMENT", st == 0x04)
    st, _ = s.call(0x50, struct.pack("<HH", 0x2DFF, 2))
    check("CMD read past $2DFF -> BAD_ADDRESS", st == 0x05)
    st, _ = s.call(0x51, struct.pack("<H", 0x29FF) + b"\x00")
    check("CMD write below $2A00 -> BAD_ADDRESS", st == 0x05)
    st, _ = s.call(0x51, struct.pack("<H", 0x2DF0))
    check("CMD write without data -> BAD_LENGTH", st == 0x03)
    # $2DF0-$2DFF: the unused end of the exec area; restored afterwards
    orig = data[0x3F0:0x400]
    pattern = bytes(range(0xA0, 0xB0))
    s.call(0x51, struct.pack("<H", 0x2DF0) + pattern)
    st, back = s.call(0x50, struct.pack("<HH", 0x2DF0, 16))
    check("CMD write/read back", st == 0 and back == pattern)
    s.call(0x51, struct.pack("<H", 0x2DF0) + orig)

    if args.exe:
        st, cur = s.call(0x50, struct.pack("<HH", 0x2C00, 1))
        if cur != b"\x00":
            print("  an exec routine is installed; disarming it first")
            s.call(0x51, struct.pack("<H", 0x2C00) + b"\x00")
            time.sleep(0.05)
        s.call(0x51, struct.pack("<H", 0x2DF0) + b"\x00")
        code = bytes([0x08, 0xE2, 0x20,              # php; sep #$20
                      0xAF, 0xF0, 0x2D, 0x00,        # lda $002DF0
                      0x1A,                          # inc a
                      0x8F, 0xF0, 0x2D, 0x00,        # sta $002DF0
                      0x28,                          # plp
                      0x6C, 0xEA, 0xFF])             # jmp ($FFEA)
        st, _ = s.call(0x51, struct.pack("<H", 0x2C00) + code)
        check("install exec routine", st == 0)
        _, c0 = s.call(0x50, struct.pack("<HH", 0x2DF0, 1))
        t0 = time.monotonic()
        time.sleep(1.0)
        _, c1 = s.call(0x50, struct.pack("<HH", 0x2DF0, 1))
        rate = ((c1[0] - c0[0]) & 0xFF) / (time.monotonic() - t0)
        check(f"exec routine ran {rate:.1f} times/s", 45 <= rate <= 65)
        s.call(0x51, struct.pack("<H", 0x2C00) + b"\x00")
        time.sleep(0.05)
        _, c2 = s.call(0x50, struct.pack("<HH", 0x2DF0, 1))
        time.sleep(0.2)
        _, c3 = s.call(0x50, struct.pack("<HH", 0x2DF0, 1))
        check("exec routine stops when $2C00 = 0", c2 == c3)
        s.call(0x51, struct.pack("<H", 0x2DF0) + orig)

    if args.watch:
        addr, k, n = int(args.watch[0], 16), int(args.watch[1]), int(args.watch[2])
        st, _ = s.call(0x10, bytes([1, 1]) + region(0xF50000, 16))
        st, _ = s.call(0x40, bytes([0]) + struct.pack("<I", addr)[:3] + bytes([k, n, 1]))
        check("register watcher", st == 0)
        end = time.monotonic() + args.seconds
        count = 0
        while time.monotonic() < end:
            try:
                op, seq, st, data = s.frame(timeout=0.5)
            except TimeoutError:
                continue
            if op == 0xC0:
                count += 1
                print(f"  event seq={seq} wid={data[0]} b={data[1]} skipped={data[2]} data={data[3:].hex()}")
        check(f"{count} watcher events", count > 0)
        st, _ = s.call(0x42)

    st, _ = s.call(0x00)
    check("exit", st == 0)
    sys.exit(1 if check.failed else 0)


if __name__ == "__main__":
    main()
