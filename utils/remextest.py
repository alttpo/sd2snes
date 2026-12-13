#!/usr/bin/env python3
"""Smoke test for the Remex (Retro Memory Extensions) protocol (see src/REMEX.md).

Requires pyserial (pip install pyserial) for a serial PORT.

PORT may also be tcp:HOST:PORT to test an emulated device such as snes9x-remex's
(on 127.0.0.1:24940 by default; snes9x's [Remex] Port setting or SNES9X_REMEX_PORT changes it).

  remextest.py PORT                       basic checks: hello, region sets, reads, errors, exit
  remextest.py PORT --watch ADDR K N      also register a watcher on counter byte ADDR (hex FXPAK
                                          address) firing when (b & (2^K-1)) == N, reading 16 bytes
                                          of WRAM at $F50000, and print events for --seconds
  remextest.py PORT --exe                 also install an NMI exec routine at $2C00 that counts
                                          frames at $2DF0, check it runs once per frame, and remove
                                          it. A game must be running, past the hook hold-off (10 s
                                          after reset by default).
  remextest.py PORT --fs                  also test the filesystem opcodes $60-$6F, in the folder
                                          /remextest on the card, which it creates and removes. Do
                                          not run it while MSU-1 is playing.
  remextest.py PORT --fs-only             only the filesystem tests (no memory access)
  remextest.py PORT --fs --fs-root DIR    for an emulated device whose SD card is the local folder
                                          DIR (the emulator's card folder, or SNES9X_REMEX_SD_ROOT):
                                          also check that symbolic links cannot reach outside it.
  remextest.py PORT --fs --fs-full        also fill the card and check DISK_FULL. Only for a card
                                          with at most 64 MiB free, such as an emulator's with
                                          SNES9X_REMEX_SD_MIB=16. With --fs-root, also check that a
                                          file put into DIR counts against the card's capacity.
  remextest.py PORT --boot PATH           also boot the ROM file PATH on the card with $07 and check
                                          that $04 then reports it (section 15)
  remextest.py PORT --reset               also reset the SNES with $05
  remextest.py PORT --menu                also return to the menu with $06 (after --boot, if given)

Every run reads $04 device information and checks the error cases of $04-$07 that have no
effect on the console (the $07 ones need the filesystem opcodes too).
"""
import argparse
import json
import os
import select
import socket
import struct
import sys
import time
import zlib


class TcpPort:
    """The subset of serial.Serial used here, over a TCP connection to an emulated FXPAK such as
    snes9x-remex's (127.0.0.1:24940 by default). Connecting opens the port, closing it drops DTR, and a
    BREAK is a reconnect: each resets the device."""

    def __init__(self, host, port, timeout=0.05):
        self.addr = (host, port)
        self.timeout = timeout
        self.buf = b""
        self._connect()

    def _connect(self):
        self.sock = socket.create_connection(self.addr)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def _fill(self, wait):
        r, _, _ = select.select([self.sock], [], [], wait)
        if not r:
            return
        d = self.sock.recv(65536)
        if not d:
            raise ConnectionError("device closed the connection")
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
        self.sock.sendall(data)

    def send_break(self, duration):
        self.sock.close()
        self.buf = b""
        self._connect()

    def reset_output_buffer(self):
        pass

    def reset_input_buffer(self):
        while self.in_waiting:
            self.buf = b""


def open_port(port):
    if port.startswith("tcp:"):
        host, _, num = port[len("tcp:"):].rpartition(":")
        return TcpPort(host or "127.0.0.1", int(num))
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
        # discard until the hello frame with our nonce: op $01, seq $FF, status 0, len >= 16
        end = time.monotonic() + 1.0
        while True:
            i = self.buf.find(nonce)
            if i >= 5 and self.buf[i - 5:i - 2] == b"\x01\xFF\x00" and self.buf[i - 2] >= 16:
                break
            if time.monotonic() > end:
                if b"USBA" in self.buf:
                    raise RuntimeError("firmware answered in legacy framing: no Remex support")
                raise TimeoutError("no hello")
            self.buf += self.s.read(max(1, self.s.in_waiting))
        self.buf = self.buf[i - 5:]
        self.seq = 0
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

    def call(self, op, payload=b"", timeout=2.0):
        seq = self.send(op, payload)
        while True:
            rop, rseq, status, data = self.frame(timeout)
            if rop & 0x80:
                print(f"  (event during call: op={rop:02x} seq={rseq} {data[:3].hex()})")
                continue
            assert (rop, rseq) == (op & 0x7F, seq), f"response op={rop:02x} seq={rseq}, want {op:02x} {seq}"
            return status, data


def recv(s, op, seq):
    """The response to a pipelined request: (status, payload)."""
    while True:
        rop, rseq, st, data = s.frame()
        if rop & 0x80:
            continue
        assert (rop, rseq) == (op & 0x7F, seq), f"response op={rop:02x} seq={rseq}, want {op:02x} {seq}"
        return st, data


def region(addr, size):
    return struct.pack("<I", addr | ((size & 0xFF) << 24))


def check(name, cond):
    print(("ok   " if cond else "FAIL ") + name)
    if not cond:
        check.failed = True


check.failed = False


def memory_tests(s, args):
    """Region sets, reads, CMD space, and with --watch or --exe those."""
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


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("port")
    ap.add_argument("--watch", nargs=3, metavar=("ADDR", "K", "N"))
    ap.add_argument("--seconds", type=float, default=5)
    ap.add_argument("--exe", action="store_true")
    ap.add_argument("--fs", action="store_true")
    ap.add_argument("--fs-root")
    ap.add_argument("--fs-only", action="store_true")
    ap.add_argument("--fs-full", action="store_true")
    ap.add_argument("--boot", metavar="PATH")
    ap.add_argument("--reset", action="store_true")
    ap.add_argument("--menu", action="store_true")
    args = ap.parse_args()

    s = Session(args.port)
    hello = s.enter()
    ver, max_sets, max_watchers, state = hello[4], hello[5], hello[6], hello[7]
    pool, fwver = struct.unpack_from("<HI", hello, 8)
    features = struct.unpack_from("<I", hello, 16)[0] if len(hello) >= 20 else 0
    print(f"v{ver} sets={max_sets} watchers={max_watchers} pool={pool} state={state:02x} fw={fwver:08x} "
          f"features={features:08x}")

    st, data = s.call(0x01, b"\x01\x02\x03\x04")
    check("hello in session", st == 0 and data[:4] == b"\x01\x02\x03\x04")

    control_tests(s, args, features)

    if not args.fs_only:
        memory_tests(s, args)

    if args.fs or args.fs_only:
        if features & 1:
            fs_tests(s, args)
            hello = s.enter()
        else:
            check("hello features bit 0 (filesystem)", False)

    st, _ = s.call(0x00)
    check("exit", st == 0)
    sys.exit(1 if check.failed else 0)


# --- console control and device information ($04-$07, section 15) ---

F_FS, F_INFO, F_RESET, F_MENU, F_BOOT = 1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4


def device_info(s):
    """$04: a dict of its fields, or None if it failed. Waits long enough for a menu reload."""
    st, d = s.call(0x04, timeout=10)
    if st != 0 or len(d) < 11:
        return None
    fwver, fpga, cfg, state = struct.unpack_from("<IHHB", d)
    i = 10
    vl = d[i]; version = d[i + 1:i + 1 + vl].decode("ascii", "replace"); i += 1 + vl
    nl = d[i]; name = d[i + 1:i + 1 + nl].decode("ascii", "replace"); i += 1 + nl
    rl = struct.unpack_from("<H", d, i)[0]; rom = d[i + 2:i + 2 + rl].decode("utf-8"); i += 2 + rl
    return dict(fw=fwver, fpga=fpga, cfg=cfg, state=state, version=version, name=name, rom=rom, extra=len(d) - i)


def control_tests(s, args, features):
    if features & F_INFO:
        info = device_info(s)
        check("$04 device information", info is not None and info["extra"] == 0)
        if info:
            print(f"  fw={info['fw']:08x} fpga={info['fpga']:04x} cfg={info['cfg']:04x} state={info['state']:02x} "
                  f"version={info['version']!r} name={info['name']!r} rom={info['rom']!r}")
        st, _ = s.call(0x04, b"\x00")
        check("$04 with a payload: BAD_LENGTH", st == BAD_LENGTH)
    else:
        print("  (hello features bit 1 clear: no $04)")
    if features & F_RESET:
        st, _ = s.call(0x05, b"\x00")
        check("$05 with a payload: BAD_LENGTH (no reset)", st == BAD_LENGTH)
    if features & F_MENU:
        st, _ = s.call(0x06, b"\x00")
        check("$06 with a payload: BAD_LENGTH (no menu)", st == BAD_LENGTH)
    else:
        st, _ = s.call(0x06)
        check("$06 not offered: BAD_OPCODE or NOT_AVAILABLE", st in (2, 0x0C))

    if features & F_BOOT:
        boot_error_tests(s, features)
    if args.boot:
        if not features & F_BOOT:
            check("hello features bit 4 ($07 boot)", False)
        else:
            t = time.monotonic()
            st, data = s.call(0x07, b"\x00" + pth(args.boot), timeout=15)
            check(f"$07 boot {args.boot} ({time.monotonic() - t:.2f} s)", st == OK)
            if st != OK:
                print(f"  status={st:02x} {data.hex()}")
            # pipelined right behind the boot: handled once the game runs
            q1 = s.send(0x07, b"\x00" + pth("/"))
            q2 = s.send(0x04)
            st1, _ = recv(s, 0x07, q1)
            st2, d = recv(s, 0x04, q2)
            check("$07 boot: next request handled after it", st1 == BAD_PATH and st2 == OK)
            info = device_info(s) if features & F_INFO else None
            if info:
                check("$04 after boot: game running, ROM path", info["state"] & 1 and
                      info["rom"].lower() == args.boot.lower())
                print(f"  rom={info['rom']!r} state={info['state']:02x}")
    if args.reset:
        if not features & F_RESET:
            check("hello features bit 2 ($05 reset)", False)
        else:
            st, _ = s.call(0x05)
            st2, _ = s.call(0x04 if features & F_INFO else 0x01, b"" if features & F_INFO else b"\0\0\0\0")
            check("$05 reset, and a request after it", st == OK and st2 == OK)
    if args.menu:
        if not features & F_MENU:
            check("hello features bit 3 ($06 menu)", False)
        else:
            t = time.monotonic()
            st, _ = s.call(0x06)
            info = device_info(s) if features & F_INFO else None
            check(f"$06 return to menu ({time.monotonic() - t:.2f} s to the next response)", st == OK)
            if info:
                check("$04 after $06: menu running", not info["state"] & 1)
                print(f"  rom={info['rom']!r} state={info['state']:02x}")


def boot_error_tests(s, features):
    """$07 requests that fail their checks and must not affect the console."""
    st, _ = s.call(0x07, b"\x00")
    check("$07 short payload: BAD_LENGTH", st == BAD_LENGTH)
    st, _ = s.call(0x07, b"\x00" + pth("/"))
    check("$07 /: BAD_PATH", st == BAD_PATH)
    st, _ = s.call(0x07, b"\x00" + pth("/a/"))
    check("$07 trailing /: BAD_PATH", st == BAD_PATH)
    st, _ = s.call(0x07, b"\x01" + pth("/remextest-no-such-file.sfc"))
    check("$07 flags 1: BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, d = s.call(0x07, b"\x00" + pth("/remextest-no-such-file.sfc"))
    check("$07 missing file: IO_ERROR FR_NO_FILE", io_error(st, d, FR_NO_FILE))
    if not features & F_FS:
        return
    top = "/remextest-boot"
    rmtree(s, top)
    st, _ = s.call(0x63, bytes([0]) + pth(top))
    if st != OK:
        check("$63 " + top, False)
        return
    st, _ = s.call(0x07, b"\x00" + pth(top))
    check("$07 folder: BAD_ARGUMENT", st == BAD_ARGUMENT)
    write_file(s, 0, top + "/empty.sfc", b"", 4096)
    st, _ = s.call(0x07, b"\x00" + pth(top + "/empty.sfc"))
    check("$07 empty file: BAD_ARGUMENT", st == BAD_ARGUMENT)
    write_file(s, 0, top + "/noext", b"\0" * 512, 4096)
    st, _ = s.call(0x07, b"\x00" + pth(top + "/noext"))
    check("$07 no extension: BAD_ARGUMENT", st == BAD_ARGUMENT)
    # open for writing: locked
    st0, _ = s.call(0x68, bytes([0, 0x0A]) + pth(top + "/locked.sfc"))
    s.call(0x6B, bytes([0, 0]) + struct.pack("<I", 0) + b"\0" * 512)
    st, d = s.call(0x07, b"\x00" + pth(top + "/locked.sfc"))
    s.call(0x69, bytes([0]))
    check("$07 file open for writing: IO_ERROR FR_LOCKED", st0 == OK and io_error(st, d, FR_LOCKED))
    rmtree(s, top)


# --- filesystem ($60-$6F, section 10) ---

OK, BAD_LENGTH, BAD_ARGUMENT, ID_RANGE, ID_IN_USE, ID_NOT_FOUND, NO_RESOURCES = 0, 3, 4, 6, 7, 8, 10
IO_ERROR, BAD_PATH, DISK_FULL = 0x0D, 0x0E, 0x0F
FR_NO_FILE, FR_NO_PATH, FR_DENIED, FR_EXIST, FR_LOCKED = 4, 5, 7, 8, 16
TOP = "/remextest"


def pth(p):
    b = p.encode() if isinstance(p, str) else p
    return struct.pack("<H", len(b)) + b


def io_error(st, data, fr):
    return st == IO_ERROR and data[:1] == bytes([fr])


def entries(data):
    """Entry records of a $6F response."""
    count, data, out = data[0], data[1:], []
    for _ in range(count):
        size, fdate, ftime, attr, flags, n = struct.unpack_from("<IHHBBH", data)
        out.append((data[12:12 + n].decode(), size, attr, flags, fdate, ftime))
        data = data[12 + n:]
    return out


def listdir(s, path, did=0):
    st, _ = s.call(0x6E, bytes([did]) + pth(path))
    if st != OK:
        return None
    out = []
    while True:
        st, data = s.call(0x6F, bytes([did]) + struct.pack("<H", 4096))
        assert st == OK
        if data[0] == 0:
            break
        out += entries(data)
    s.call(0x69, bytes([did]))
    return out


def rmtree(s, path):
    st, data = s.call(0x62, pth(path))
    if st != OK:
        return
    if data[8] & 0x10:
        for name, *_ in listdir(s, path) or []:
            rmtree(s, path + "/" + name)
    s.call(0x66, bytes([2]) + struct.pack("<HHBB", 0, 0, 0, 0x01) + pth(path))  # not read-only
    s.call(0x64, pth(path))


def write_file(s, fid, path, data, max_io, mode=0x0A):
    """Open, pipelined writes of max_io bytes, close: the statuses."""
    seqs = [(0x68, s.send(0x68, bytes([fid, mode]) + pth(path)))]
    for off in range(0, len(data), max_io):
        seqs.append((0x6B, s.send(0x6B, bytes([fid, 0]) + struct.pack("<I", off) + data[off:off + max_io])))
    seqs.append((0x69, s.send(0x69, bytes([fid]))))
    return [recv(s, op, q)[0] for op, q in seqs]


def read_file(s, fid, path, size, max_io):
    """Open, pipelined reads, close: the data, or None."""
    seqs = [s.send(0x68, bytes([fid, 1]) + pth(path))]
    for off in range(0, size, max_io):
        seqs.append(s.send(0x6A, bytes([fid]) + struct.pack("<IH", off, min(max_io, size - off))))
    cl = s.send(0x69, bytes([fid]))
    st, _ = recv(s, 0x68, seqs[0])
    out = b""
    for q in seqs[1:]:
        rst, d = recv(s, 0x6A, q)
        out += d
    recv(s, 0x69, cl)
    return out if st == OK else None


def fs_tests(s, args):
    st, info = s.call(0x60)
    check("$60 filesystem info", st == OK and len(info) >= 12)
    max_handles, max_files, max_dirs, fstate = info[0], info[1], info[2], info[3]
    max_path, max_io, max_crc = struct.unpack_from("<HHI", info, 4)
    print(f"  handles={max_handles} files={max_files} dirs={max_dirs} state={fstate:02x} "
          f"max_path={max_path} max_io={max_io} max_crc={max_crc}")
    if not fstate & 1:
        check("card mounted", False)
        return
    if fstate & 2:
        check("MSU-1 is not streaming", False)
        return
    st, _ = s.call(0x60, b"\x00")
    check("$60 with a payload -> BAD_LENGTH", st == BAD_LENGTH)

    t0 = time.monotonic()
    st, free = s.call(0x61)
    if st == OK:
        cb, total, freec = struct.unpack("<III", free)
        print(f"  free space: {freec * cb / 2**20:.0f} of {total * cb / 2**20:.0f} MiB in {cb}-byte clusters "
              f"({(time.monotonic() - t0) * 1000:.0f} ms)")
    check("$61 free space", st == OK and len(free) == 12)

    # path rules, through $62
    vec = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "remex_paths.json"),
                     encoding="utf-8"))["vectors"]
    bad = []
    for v in vec:
        if v.get("max_path", 255) != max_path:
            continue
        p = bytes.fromhex(v["hex"]) if "hex" in v else v["path"].encode()
        st, _ = s.call(0x62, pth(p))
        if (st != BAD_PATH) != v["valid"]:
            bad.append((p, st))
    check(f"path rules: {len(vec)} vectors" + (f"; wrong: {bad[:3]}" if bad else ""), not bad)
    st, _ = s.call(0x63, b"\x00" + pth("/"))
    check("make folder / -> BAD_PATH", st == BAD_PATH)
    st, _ = s.call(0x62, pth("/x") + b"\x00")
    check("stat with a byte too many -> BAD_LENGTH", st == BAD_LENGTH)
    st, _ = s.call(0x62, struct.pack("<H", 10) + b"/x")
    check("path_len past the payload -> BAD_LENGTH", st == BAD_LENGTH)

    s.call(0x67)
    rmtree(s, TOP)
    st, _ = s.call(0x63, b"\x00" + pth(TOP + "/a/b"))
    check("make folder without parents -> FR_NO_PATH", st == IO_ERROR)
    st, _ = s.call(0x63, b"\x02" + pth(TOP + "/a/b"))
    check("make folders with parents", st == OK)
    st, d = s.call(0x63, b"\x00" + pth(TOP + "/A"))
    check("make an existing folder -> FR_EXIST", io_error(st, d, FR_EXIST))
    st, _ = s.call(0x63, b"\x01" + pth(TOP + "/A"))
    check("make an existing folder with bit 0", st == OK)
    st, _ = s.call(0x63, b"\x04" + pth(TOP + "/c"))
    check("make folder flags bit 2 -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, d = s.call(0x62, pth(TOP))
    check("stat a folder", st == OK and d[8] & 0x10 and d[12:].decode() == TOP[1:])
    st, d = s.call(0x62, pth("/"))
    check("stat /", st == OK and d[8] == 0x10 and d[10:12] == b"\x00\x00")

    # files: pipelined write and read, CRC
    data = os.urandom(5 * max_io + 123)
    big = TOP + "/Big File.bin"
    sts = write_file(s, 0, big, data, max_io)
    check(f"pipelined write of {len(data)} bytes", all(x == OK for x in sts))
    t0 = time.monotonic()
    back = read_file(s, 1, big.upper(), len(data), max_io)
    dt = time.monotonic() - t0
    check(f"pipelined read back, case-insensitive ({len(data) / dt / 1024:.0f} KiB/s)", back == data)
    st, d = s.call(0x62, pth(big.lower()))
    check("stat keeps the stored case", st == OK and struct.unpack_from("<I", d)[0] == len(data)
          and d[12:].decode() == "Big File.bin")

    s.call(0x68, bytes([0, 1]) + pth(big))
    crc, pieces = 0, 0
    for off in range(0, len(data), max_crc):
        n = min(max_crc, len(data) - off)
        st, d = s.call(0x6D, bytes([0]) + struct.pack("<III", off, n, crc))
        crc = struct.unpack("<I", d)[0] if st == OK else -1
        pieces += 1
    check(f"CRC-32 in {pieces} pieces matches zlib", crc == zlib.crc32(data))
    st, d = s.call(0x6D, bytes([0]) + struct.pack("<III", 100, 1000, 0))
    check("CRC-32 of a range", st == OK and struct.unpack("<I", d)[0] == zlib.crc32(data[100:1100]))
    st, d = s.call(0x6D, bytes([0]) + struct.pack("<III", 7, 0, 0x12345678))
    check("CRC-32 of 0 bytes is crc_in", st == OK and d == struct.pack("<I", 0x12345678))
    st, _ = s.call(0x6D, bytes([0]) + struct.pack("<III", len(data) - 1, 2, 0))
    check("CRC-32 past the end -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, _ = s.call(0x6D, bytes([0]) + struct.pack("<III", 0, max_crc + 1, 0))
    check("CRC-32 over max_crc -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, d = s.call(0x6A, bytes([0]) + struct.pack("<IH", len(data) - 3, 100))
    check("read at the end is short", st == OK and d == data[-3:])
    st, d = s.call(0x6A, bytes([0]) + struct.pack("<IH", len(data) + 5, 100))
    check("read past the end is empty", st == OK and d == b"")
    st, _ = s.call(0x6A, bytes([0]) + struct.pack("<IH", 0, 0))
    check("read of 0 bytes -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, _ = s.call(0x6A, bytes([0]) + struct.pack("<IH", 0, max_io + 1))
    check("read over max_io -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, _ = s.call(0x6B, bytes([0, 0]) + struct.pack("<I", 0) + b"x")
    check("write on a read handle -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, d = s.call(0x64, pth(big))
    check("remove an open file -> FR_LOCKED", io_error(st, d, FR_LOCKED))
    st, d = s.call(0x65, b"\x00" + pth(big) + pth(TOP + "/x"))
    check("rename an open file -> FR_LOCKED", io_error(st, d, FR_LOCKED))
    st, d = s.call(0x68, bytes([1, 2]) + pth(big))
    check("open for writing while reading -> FR_LOCKED", io_error(st, d, FR_LOCKED))
    st, _ = s.call(0x68, bytes([1, 1]) + pth(big))
    check("a second reader", st == OK)
    s.call(0x69, b"\x01")

    # handle IDs and limits
    st, _ = s.call(0x68, bytes([0, 1]) + pth(big))
    check("open on an ID in use -> ID_IN_USE", st == ID_IN_USE)
    st, _ = s.call(0x68, bytes([max_handles, 1]) + pth(big))
    check("open on ID max_handles -> ID_RANGE", st == ID_RANGE)
    for i in range(1, max_files):
        s.call(0x68, bytes([i, 1]) + pth(big))
    st, _ = s.call(0x68, bytes([max_files, 1]) + pth(big))
    check(f"open file {max_files + 1} -> NO_RESOURCES", st == NO_RESOURCES)
    st, _ = s.call(0x67)
    check("$67 close all", st == OK)
    st, _ = s.call(0x69, b"\x00")
    check("close a closed ID -> ID_NOT_FOUND", st == ID_NOT_FOUND)
    st, _ = s.call(0x69, bytes([max_handles]))
    check("close ID max_handles -> ID_RANGE", st == ID_RANGE)
    st, _ = s.call(0x68, bytes([0, 0]) + pth(big))
    check("open mode 0 -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, _ = s.call(0x68, bytes([0, 0x05]) + pth(big))
    check("open read-only create -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, d = s.call(0x68, bytes([0, 0x06]) + pth(big))
    check("open create-new of an existing file -> FR_EXIST", io_error(st, d, FR_EXIST))
    st, d = s.call(0x68, bytes([0, 1]) + pth(TOP + "/missing"))
    check("open a missing file -> FR_NO_FILE", io_error(st, d, FR_NO_FILE))
    st, d = s.call(0x68, bytes([0, 1]) + pth(TOP + "/missing/x"))
    check("open in a missing folder -> FR_NO_PATH", io_error(st, d, FR_NO_PATH))
    st, d = s.call(0x68, bytes([0, 1]) + pth(TOP + "/a"))
    check("open a folder as a file -> FR_DENIED", io_error(st, d, FR_DENIED))

    # a failed open makes the pipelined requests on its ID fail with ID_NOT_FOUND
    q1 = s.send(0x68, bytes([3, 1]) + pth(TOP + "/missing"))
    q2 = s.send(0x6A, bytes([3]) + struct.pack("<IH", 0, 16))
    q3 = s.send(0x69, bytes([3]))
    r = [recv(s, 0x68, q1)[0], recv(s, 0x6A, q2)[0], recv(s, 0x69, q3)[0]]
    check("pipelined open/read/close after a failed open", r == [IO_ERROR, ID_NOT_FOUND, ID_NOT_FOUND])

    # writes, truncation
    small = TOP + "/small.txt"
    check("create a small file", write_file(s, 0, small, b"hello", max_io, mode=0x06) == [OK, OK, OK])
    s.call(0x68, bytes([0, 0x03]) + pth(small))
    st, _ = s.call(0x6B, bytes([0, 0]) + struct.pack("<I", 6) + b"x")
    check("write past the end -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, _ = s.call(0x6B, bytes([0, 2]) + struct.pack("<I", 0) + b"x")
    check("write flags bit 1 -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, _ = s.call(0x6B, bytes([0, 0]) + struct.pack("<I", 0))
    check("write of 0 bytes -> BAD_LENGTH", st == BAD_LENGTH)
    st, _ = s.call(0x6B, bytes([0, 0]) + struct.pack("<I", 0) + bytes(max_io + 1))
    check("write over max_io -> BAD_LENGTH", st == BAD_LENGTH)
    st, _ = s.call(0x6B, bytes([0, 1]) + struct.pack("<I", 5) + b" world")
    check("append with flush", st == OK)
    st, _ = s.call(0x6C, bytes([0]) + struct.pack("<I", 12))
    check("truncate to more -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, _ = s.call(0x6C, bytes([0]) + struct.pack("<I", 8))
    check("truncate", st == OK)
    s.call(0x69, b"\x00")
    check("small file holds 'hello wo'", read_file(s, 0, small, 100, max_io) == b"hello wo")

    # folders
    st, _ = s.call(0x6F, bytes([0]) + struct.pack("<H", 4096))
    check("read folder on a closed ID -> ID_NOT_FOUND", st == ID_NOT_FOUND)
    st, _ = s.call(0x6E, bytes([0]) + pth(TOP))
    check("open folder", st == OK)
    st, _ = s.call(0x6F, bytes([0]) + struct.pack("<H", 777))
    check("read folder max_bytes 777 -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, _ = s.call(0x6A, bytes([0]) + struct.pack("<IH", 0, 16))
    check("read file on a folder handle -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    s.call(0x69, b"\x00")
    names = sorted(e[0] for e in listdir(s, TOP))
    check(f"listing {names}", names == ["Big File.bin", "a", "small.txt"])
    st, d = s.call(0x6E, bytes([0]) + pth(small))
    check("open a file as a folder -> FR_NO_PATH", io_error(st, d, FR_NO_PATH))
    for i in range(max_dirs):
        s.call(0x6E, bytes([i]) + pth(TOP))
    st, _ = s.call(0x6E, bytes([max_dirs]) + pth(TOP))
    check(f"open folder {max_dirs + 1} -> NO_RESOURCES", st == NO_RESOURCES)
    s.call(0x67)
    many = [f"n{i:03d}-{'x' * 40}" for i in range(60)]
    for n in many:
        s.call(0x63, b"\x00" + pth(TOP + "/a/b/" + n))
    got = listdir(s, TOP + "/a/b")
    check("a listing of 60 entries in several batches", sorted(e[0] for e in got) == many)

    # rename and move
    st, _ = s.call(0x65, b"\x00" + pth(small) + pth(TOP + "/a/moved.txt"))
    check("move to another folder", st == OK)
    st, _ = s.call(0x65, b"\x00" + pth(TOP + "/a/moved.txt") + pth(TOP + "/a/MOVED.txt"))
    st2, d = s.call(0x62, pth(TOP + "/a/moved.txt"))
    check("case-only rename", st == OK and st2 == OK and d[12:].decode() == "MOVED.txt")
    st, d = s.call(0x65, b"\x00" + pth(TOP + "/a/MOVED.txt") + pth(big))
    check("rename over a file -> FR_EXIST", io_error(st, d, FR_EXIST))
    st, d = s.call(0x65, b"\x01" + pth(TOP + "/a/MOVED.txt") + pth(TOP + "/a/b"))
    check("replace a folder -> FR_EXIST", io_error(st, d, FR_EXIST))
    st, _ = s.call(0x65, b"\x00" + pth(TOP + "/a") + pth(TOP + "/a/b/c"))
    check("move a folder into itself -> BAD_PATH", st == BAD_PATH)
    st, _ = s.call(0x65, b"\x00" + pth("/") + pth("/x"))
    check("rename / -> BAD_PATH", st == BAD_PATH)
    st, _ = s.call(0x65, b"\x02" + pth(big) + pth("/x"))
    check("rename flags bit 1 -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    st, _ = s.call(0x65, b"\x01" + pth(TOP + "/a/MOVED.txt") + pth(big))
    st2, d = s.call(0x62, pth(big))
    check("replace a file", st == OK and st2 == OK and struct.unpack_from("<I", d)[0] == 8)

    # set file info
    fdate, ftime = (2021 - 1980) << 9 | 3 << 5 | 4, 5 << 11 | 6 << 5 | 7
    st, _ = s.call(0x66, bytes([3]) + struct.pack("<HHBB", fdate, ftime, 0x01, 0x01) + pth(big))
    st2, d = s.call(0x62, pth(big))
    check("set time and read-only", st == OK and st2 == OK and struct.unpack_from("<HHB", d, 4) ==
          (fdate, ftime, d[8]) and d[8] & 0x01)
    st, d = s.call(0x68, bytes([0, 2]) + pth(big))
    check("open a read-only file for writing -> FR_DENIED", io_error(st, d, FR_DENIED))
    st, d = s.call(0x64, pth(big))
    check("remove a read-only file -> FR_DENIED", io_error(st, d, FR_DENIED))
    st, _ = s.call(0x66, bytes([2]) + struct.pack("<HHBB", 0, 0, 0x00, 0x10) + pth(big))
    check("set the folder attribute -> BAD_ARGUMENT", st == BAD_ARGUMENT)
    s.call(0x66, bytes([2]) + struct.pack("<HHBB", 0, 0, 0, 0x01) + pth(big))
    st, d = s.call(0x64, pth(TOP + "/a"))
    check("remove a non-empty folder -> FR_DENIED", io_error(st, d, FR_DENIED))

    # a session reset closes handles, keeping what was written
    s.call(0x68, bytes([0, 0x0A]) + pth(TOP + "/reset.bin"))
    s.call(0x6B, bytes([0, 0]) + struct.pack("<I", 0) + b"kept")
    s.enter()
    st, _ = s.call(0x69, b"\x00")
    check("handles are closed by a reset", st == ID_NOT_FOUND)
    check("written data survives the reset", read_file(s, 0, TOP + "/reset.bin", 100, max_io) == b"kept")

    if args.fs_root:
        fs_root_tests(s, args.fs_root)
    if args.fs_full:
        fs_full_tests(s, args.fs_root, max_io)

    rmtree(s, TOP)
    st, d = s.call(0x62, pth(TOP))
    check("clean up", io_error(st, d, FR_NO_FILE))


def free_space(s):
    st, d = s.call(0x61)
    assert st == OK
    return struct.unpack("<III", d)


def fs_full_tests(s, root, max_io):
    """Fill the card: writes stop at its free space with DISK_FULL (sections 10.7.5, 14.1)."""
    cb, total, freec = free_space(s)
    if freec * cb > 64 << 20:
        check(f"--fs-full: the card has {freec * cb >> 20} MiB free, more than 64 MiB", False)
        return
    if root:
        # an emulator counts files put into its folder: 3 clusters and a byte take 4
        with open(os.path.join(root, TOP[1:], "host.bin"), "wb") as f:
            f.write(bytes(3 * cb + 1))
        cb2, total2, freec2 = free_space(s)
        check("a file put into --fs-root counts against the capacity", (total2, freec2) == (total, freec - 4))
        os.unlink(os.path.join(root, TOP[1:], "host.bin"))
        check("and is freed when removed", free_space(s) == (cb, total, freec))

    path = TOP + "/full.bin"
    room = freec * cb
    st, _ = s.call(0x68, bytes([0, 0x0A]) + pth(path))
    check("open a file to fill the card", st == OK)
    chunk = bytes(max_io)
    off, full, bad = 0, None, []
    t0 = time.monotonic()
    while full is None and off <= room + cb:
        seqs = []
        for _ in range(64):
            seqs.append((off, s.send(0x6B, bytes([0, 0]) + struct.pack("<I", off) + chunk)))
            off += len(chunk)
        for o, q in seqs:
            st, d = recv(s, 0x6B, q)
            if full is not None:
                continue  # past the end of the full file: DISK_FULL or BAD_ARGUMENT
            if st == DISK_FULL and len(d) == 2:
                full = o + struct.unpack("<H", d)[0]
            elif st != OK:
                bad.append((o, st))
    dt = time.monotonic() - t0
    check(f"writes stop with DISK_FULL at the free space ({room >> 20} MiB, "
          f"{(full or 0) / dt / 1024:.0f} KiB/s)" + (f"; errors {bad[:3]}" if bad else ""),
          full == room and not bad)
    check("$61: no free clusters", free_space(s)[2] == 0)
    st, d = s.call(0x6B, bytes([0, 0]) + struct.pack("<I", room) + b"x")
    check("a full card: DISK_FULL, written 0", st == DISK_FULL and d == b"\x00\x00")
    st, _ = s.call(0x6B, bytes([0, 0]) + struct.pack("<I", 0) + b"overwrite")
    check("a full card: overwriting works", st == OK)
    st, _ = s.call(0x6C, bytes([0]) + struct.pack("<I", room - cb))
    check("truncating frees a cluster", st == OK and free_space(s)[2] == 1)
    st, _ = s.call(0x6B, bytes([0, 0]) + struct.pack("<I", room - cb) + chunk)
    check("which can be written again", st == OK)
    s.call(0x69, b"\x00")
    s.call(0x64, pth(path))
    check("removing the file frees the card", free_space(s) == (cb, total, freec))


def fs_root_tests(s, root):
    """An emulated device must not reach outside its folder (section 14.1)."""
    import tempfile
    host = os.path.join(root, TOP[1:])
    check("the test folder is in --fs-root", os.path.isdir(host))
    outside = tempfile.mkdtemp()
    with open(os.path.join(outside, "secret.txt"), "w") as f:
        f.write("secret")
    os.symlink(os.path.join(outside, "secret.txt"), os.path.join(host, "link.txt"))
    os.symlink(outside, os.path.join(host, "linkdir"))
    st, d = s.call(0x62, pth(TOP + "/link.txt"))
    check("a link to a file does not exist", io_error(st, d, FR_NO_FILE))
    st, d = s.call(0x68, bytes([0, 1]) + pth(TOP + "/linkdir/secret.txt"))
    check("a path through a linked folder -> FR_NO_PATH", io_error(st, d, FR_NO_PATH))
    st, d = s.call(0x65, b"\x00" + pth(TOP + "/reset.bin") + pth(TOP + "/linkdir/stolen.bin"))
    check("no move into a linked folder", io_error(st, d, FR_NO_PATH))
    names = [e[0] for e in listdir(s, TOP)]
    check("links are left out of listings", "link.txt" not in names and "linkdir" not in names)
    for name in ("CON", "nul.txt", "com1"):
        st, _ = s.call(0x62, pth(TOP + "/" + name))
        check(f"Windows device name {name} -> BAD_PATH", st == BAD_PATH)
    os.unlink(os.path.join(host, "link.txt"))
    os.unlink(os.path.join(host, "linkdir"))
    check("nothing outside was touched", os.listdir(outside) == ["secret.txt"])
    os.unlink(os.path.join(outside, "secret.txt"))
    os.rmdir(outside)


if __name__ == "__main__":
    main()
