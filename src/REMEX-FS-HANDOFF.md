# Remex filesystem: implementation handoff

Status, 2026-12-12: the protocol is specified in `REMEX.md` section 10 (filesystem opcodes
`$60`–`$6F`) and section 14.1 (filesystem on an emulated device), commit `e7b7c07` on `jsd-fw`.
Steps 2 to 5 of section 8 are done (snes-devices, emulator, SNI, firmware). Step 6 (hardware) is
partly done: on 2026-12-12 `remextest.py` passed in full on an FXPAK Pro (section 8.1). The rest of
step 6 and the open questions (section 9) remain.
This document is the plan for the implementation. Where it and `REMEX.md` disagree, `REMEX.md`
wins: fix this document.

## 1. Why

The legacy USB protocol's file commands (`usbinterface.c`) are not enough:

- **Using them ends the Remex session.** A legacy `GET`/`PUT`/`LS` sends `$00` first
  (snes-devices `drivers/fxpakpro/remexdevice.go`). Region sets and watchers are dropped, and watch
  streams have a gap until `resumeRemex` restores them.
- **The emulator has no files at all.** The TCP device is Remex-only (`initRemexOnly`), so SNI's
  `DeviceFilesystem` does not work against it.
- **Whole files only.** `GET` reads the whole file; `PUT` always uses `FA_CREATE_ALWAYS`. No ranged
  reads, resumed uploads, partial updates or truncation.
- **Errors are one bit** (`server_info.error |= …`); the `FRESULT` is lost.
- **`MV` only renames within the same folder** (`usbinterface.c`, `USBINT_SERVER_OPCODE_MV`).
- **Missing:** stat, free space, setting timestamps, creating parent folders, checksums.
- **No protection for open files:** `_FS_LOCK 0`, so the `.msu`/`.pcm` files `msu1.c` streams
  from can be overwritten or deleted.
- **Paths are raw bytes** read as CP1252, with no length rule; `.` and `..` appear in listings
  (`_FS_RPATH 2`).

In SNI, `DeviceFilesystem.PutFile`/`GetFile` carry the whole file in one message
(`PutFileRequest.data`, `GetFileResponse.data`; `services/grpcimpl/filesystem.go` buffers it). A
client blocks for the whole transfer with no progress, must hold the whole file in memory, cannot
resume, and gRPC clients' default 4 MB receive limit breaks `GetFile` for large ROMs and MSU-1
`.pcm` files (the SNI server itself allows 100 MB, `services/grpcimpl/grpc.go`).

## 2. Decisions

Decided by the user:

- Filesystem access is new Remex opcodes; the legacy file commands are not extended.
- An emulated device works only inside one dedicated local folder (ROMs, MSU-1 files) and never
  grants wider access to the host's filesystem.
- SNI gets a **new gRPC service, `DeviceRemexFilesystem`**, that exposes the opcodes directly,
  with streamed reads and writes and progress.
- The **existing `DeviceFilesystem` RPCs use Remex when the device supports it**, so file
  operations no longer leave and re-enter the protocol. Its proto does not change (existing
  services must not change).

Defaults chosen in the spec, not yet explicitly confirmed by the user (cheap to change):

- While MSU-1 is streaming, filesystem opcodes answer `BUSY` (as `$03` does), rather than
  throttling SD access.
- Booting a ROM stays legacy-only (`BootFile` still leaves Remex) until a later boot opcode.
- The emulator's filesystem is off unless a root folder is configured; there is no default folder.
- Planned firmware limits: 8 handles, 2 open files, 2 open folders, `max_path` 255, `max_io` 4096,
  `max_crc` 65536. To be confirmed by measuring RAM (section 4).

## 3. Protocol summary

See `REMEX.md` for the exact formats. In short:

- Hello grows to 20 bytes with `features u32`; bit 0 = filesystem.
- New statuses `$0E BAD_PATH`, `$0F DISK_FULL` (payload `written u16`). `IO_ERROR` carries a fixed
  list of `FRESULT` values (section 10.2).
- Paths: `path_len u16` + UTF-8, absolute, CP1252-representable, rules in section 10.3. Names match
  case-insensitively.
- Handles: host-chosen IDs in one space for files and folders, with separate `max_files` and
  `max_dirs` caps. All closed (with `f_close`) on every session reset.
- Opcodes: `$60` info, `$61` free space, `$62` stat, `$63` mkdir, `$64` remove, `$65` rename/move,
  `$66` set info, `$67` close all, `$68` open file, `$69` close, `$6A` read, `$6B` write, `$6C`
  truncate, `$6D` CRC-32 (zlib-style continuation), `$6E` open folder, `$6F` read folder.
- Writes may not start past the end of the file. `_FS_LOCK` semantics: many readers or one writer,
  including files the firmware holds open.
- While a game runs, at most one filesystem request per main-loop pass.

## 4. Firmware (this repo, `jsd-fw`)

1. **`remexfs.c`/`remexfs.h`** with the `$6x` handlers, dispatched from `remex_dispatch` in
   `remex.c`. Handle table, `FIL`/`DIR` objects and path buffers in `IN_AHBRAM`, cleared and closed
   by `remex_reset`. Add the hello `features` word in `remex_send_hello`.
2. **Path decoding while receiving:** a streaming UTF-8 → CP1252 decoder (reverse of the
   `ff_convert` table in `ccsbcs.c`) that applies the rules of section 10.3 into a 256-byte buffer.
   Rename needs two buffers. Legacy and Remex never run at once, so the second can be the legacy
   `fbuf`, and one file slot can reuse the legacy `fh`/`dh` in `usbinterface.c`.
3. **Rename details:** FatFs R0.11 `f_rename` does not stop moving a folder into its own subfolder
   (check it and answer `BAD_PATH`), and fails a case-only rename with `FR_EXIST` (go through a
   temporary name). Replace = `f_unlink`, then `f_rename`.
4. **Folder reads:** skip `.`, `..` and the volume label; when the long name is empty after
   conversion, send the 8.3 name and set `flags` bit 0.
5. **Writes:** receive ring → 512-byte chunks → `f_write`, the same pace as legacy `PUT`. A short
   write with `FR_OK` is `DISK_FULL`. Check handle, mode and offset before writing anything.
6. **CRC:** `crc32.h` is the standard reflected `$04C11DB7`; adapt it to zlib's continuation
   (`crc_in` 0 starts; check the init/final XOR against `zlib.crc32`).
7. **MSU-1 and the main loop:** `BUSY` when `!is_msu_free_to_save()` (as `op_sync_sram` does). One
   filesystem request per pass while a game runs (the 8-per-pass loop in `remex_service`).
8. **Turn on `_FS_LOCK`** in `ffconf.h`, sized for every file and folder the firmware can have open
   at once (`file_handle`, `msudata`, `msuaudio`, legacy `fh`/`dh`, Remex handles). First audit
   every `f_open`, `f_opendir`, `f_rename` and `f_unlink` caller (`fileops.c`, `msu1.c`, `cfg.c`,
   `savestate.c`, `memory.c`, `smc.c`, menu code) for double opens or renaming open files.
9. **Measure RAM** with `arm-none-eabi-size` for mk3 (LPC1756) and mk3-stm32 builds (built in this
   docker repo), then set the limits. `FIL` is about 550 bytes with `_FS_TINY 0`.
10. **`utils/remextest.py`:** tests for every opcode and status, the path-rejection list,
    pipelined write-then-read, CRC against `zlib.crc32`, handle limits, handles closed on BREAK.

### 4.1 As built

- `remexfs.c` (opcodes), `remexpath.c` (path decoder, UTF-8 names), `remex_int.h` (what `remex.c`
  shares with them). The handle table is in zeroed RAM, so a reset before the first session never
  closes the uninitialised `FIL`/`DIR` objects in AHB RAM. The legacy `fh`/`dh`/`fbuf` are not
  reused: everything fits without them.
- Limits as planned: 8 handles, 2 files, 2 folders, `max_path` 255, `max_io` 4096, `max_crc` 65536.
- RAM, LPC1756 (mk3), before → after: AHB RAM 12716 → 15228 of 16384 bytes (1156 free); `.data` +
  `.bss` 11348 → 11580 of 16272 (4692 left for the stack, which the new code uses little of: under
  110 bytes per frame before FatFs). Flash 122.9 → 129.6 KB of 208 KB. mk3-stm32 has the same AHB
  figure inside its 64 KiB RAM.
- `$6F` reads its entries twice (from a saved copy of the `DIR`): once to count what fits in
  `max_bytes`, once to send them, so no response buffer is needed. `$6A` reads the first 512 bytes
  before the response header. A card failure after the header ends the session (now in REMEX.md).
- At most one filesystem request per pass while a game runs: `remex_service` holds back the header
  of a second one until the next pass.
- FatFs changes (`ff.c`, `ff.h`): `FILINFO.lfnlost` marks a long name that did not convert to
  CP1252 (the short-name flag); `f_stat` now returns the stored long name instead of the caller's
  spelling (R0.11 compares names in place and never loads the stored one). `f_rename` refusing a
  case-only rename and not stopping a folder move into itself are handled in `remexfs.c`, as is
  `f_open` saying `FR_NO_FILE` for a folder (`FR_DENIED`).
- FatFs keys an open folder's lock by its own cluster, but remove and rename look up the entry in
  the parent, so it would not stop removing a folder that a handle lists. `remexfs.c` checks open
  folder handles by cluster (emulator and remexsim already refused; REMEX.md now says so).
- `_FS_LOCK` is 12: the firmware's own `file_handle`, `msudata`, `msuaudio`, the menu's folder
  scan, legacy `fh`/`dh` (never at the same time as Remex), Remex's 2 files and 2 folders, and the
  CLI's objects. The audit found objects left open, which would hold a lock entry: `file_open` now
  closes a handle a caller left open, `msu1_check` closes the previous game's `.msu`, `load_rom` and
  `load_sram_offload` close on their early returns, the CLI's `ls` and `cat` close what they open,
  and the legacy `GET`/`PUT`/`LS` close a transfer that was cut short before opening another.
- `utils/remextest.py --fs-only` runs only the filesystem checks. `src/utils/remexpath_test.py`
  checks the decoder against `utils/remex_paths.json`.

## 5. Emulator (snes9x-emunwa, branch `jsd-macos-gtk`, `fxpak-remex/`)

1. **Configuration:** `SNES9X_FXPAK_SD_ROOT=<dir>`. Unset: hello `features` bit 0 clear and `$6x`
   answers `NOT_AVAILABLE`. Never fall back to the current, ROM or home folder. At startup resolve
   the root once (`weakly_canonical`/`realpath`), require an existing folder, log it.
2. **Separate `sandbox_fs` unit**, not mixed into the near-verbatim port of `remex.c`, so it is easy
   to review. It owns path validation, resolution, handles, locking and error mapping.
3. **Containment (section 14.1):**
   - Validate every path with the section 10.3 rules (shared test vectors with the firmware).
   - Resolve one component at a time from the root with `symlink_status`. Symlinks, junctions and
     other reparse points, FIFOs, devices and sockets count as missing and are left out of listings.
   - Reject Windows device names (`CON`, `NUL`, `COM1`…, any extension) on every platform.
   - `/` cannot be removed or renamed.
   - Threat model: loopback only, so a local process that can swap folders mid-request already has
     the user's file access. Per-component `std::filesystem` checks are enough.
4. **FAT behaviour:** case-insensitive lookup (exact name first, then scan the folder; needed on
   Linux), 4 GiB − 1 size limit, FAT local date/time at 2-second resolution, attributes (folder,
   read-only, hidden on Windows), names that are not CP1252-representable left out of listings,
   `_FS_LOCK`-style locking among handles, free space from `statvfs`/`GetDiskFreeSpaceEx` in 32 KiB
   clusters, `errno`/Win32 errors mapped to the `FRESULT` values.
5. Optional SD latency model, `SNES9X_FXPAK_SD_NS`, in the style of the existing timing variables.
6. **README:** the variable, the containment rules, the differences from hardware.
7. Open question: should the GTK and win32 frontends get a settings field for the root folder?

## 6. snes-devices (branch `remex`, `drivers/fxpakpro/`)

1. **`remexsim/`:** an in-memory filesystem with FAT rules, optionally backed by a folder using the
   emulator's containment rules. Keeps tests self-contained.
2. **`remexfs.go`:** a file client on the Remex session.
   - Handle IDs from the device's pool; when it is empty, requests wait rather than fail (several
     gRPC clients share one device).
   - Reads and writes of `max_io` bytes, with a bounded number in flight (about 4), so memory
     requests from other clients still go out between chunks.
   - On context cancellation, close the handle (`$69`); an atomic write also removes its temporary
     file.
   - Long-running requests (`$61` the first time, large writes) need timeouts of several seconds.
3. **New `devices.RemexFilesystem` interface:** stat, info, listing, ranged read and write (on
   `io.Reader`/`io.Writer` with progress callbacks), truncate, CRC, set info.
4. **Existing `DeviceFilesystem` methods** (`filesystem.go`, `ls.go`, `mkdir.go`, `rm.go`, `mv.go`,
   `putfile.go`, `getfile.go`) use Remex whenever hello has `features` bit 0; legacy only for
   firmware without it. Keep legacy semantics:
   - `PutFile` = open mode 2 (create or truncate), like `FA_CREATE_ALWAYS`.
   - `RenameFile(path, newFilename)` = destination in the source's folder.
   - `MakeDirectory` fails if the folder exists.
   - Paths: add a leading `/`, drop a trailing one.
   - Non-ASCII names become correct UTF-8 (legacy sent UTF-8 bytes as raw CP1252). Release-note
     this behaviour change.
   - `BootFile` stays legacy.
5. **`remexdevice.go`:** update the header comment ("everything else (files, INFO, reset, boot) is
   legacy-only"), advertise the filesystem capabilities on TCP emulator devices whose hello has
   bit 0 (`initRemexOnly` leaves them out today). `resumeRemex` is then only needed for the
   remaining legacy-only commands.
6. **Error mapping**, shared by both services:

   | Device | gRPC |
   |---|---|
   | `FR_NO_FILE`, `FR_NO_PATH` | `NotFound` |
   | `FR_EXIST` | `AlreadyExists` |
   | `FR_DENIED`, `FR_LOCKED` | `FailedPrecondition` |
   | `BAD_PATH` | `InvalidArgument` |
   | `DISK_FULL` | `ResourceExhausted` |
   | `BUSY` | `Unavailable` |
   | `NOT_AVAILABLE` | `FailedPrecondition` |

## 7. SNI (branch `remex`)

### 7.1 New service `DeviceRemexFilesystem`

Next to `DeviceRemex` in `protos/sni/sni.proto`, with a new capability `RemexFilesystem = 31`.
Handles stay inside SNI: every RPC names a path. Fields mirror the Remex wire format, compact with
no optional fields, as in `DeviceRemex`.

| RPC | Kind | Opcodes | Notes |
|---|---|---|---|
| `FilesystemInfo` | unary | `$60`, `$61` if `freeSpace` | Limits, card and MSU-1 state, free space. |
| `Stat` | unary | `$62` | Size, FAT date and time, attributes, stored name, short-name flag. |
| `ListDirectory` | server stream | `$6E`/`$6F`/`$69` | One message per `$6F` batch. |
| `MakeDirectory` | unary | `$63` | `existOk`, `parents`. |
| `Remove` | unary | `$64` | File or empty folder. |
| `Rename` | unary | `$65` | Full source and destination paths (moves between folders); `replace`. |
| `SetFileInfo` | unary | `$66` | FAT date and time, attributes and mask. |
| `ReadFile` | server stream | `$68`/`$6A`…/`$69` | Request `path`, `offset`, `length` (0 = to the end). First response has the file size; each has `offset` and `data`. |
| `WriteFile` | bidirectional stream | `$68`/`$6B`…/`$69`, `$6D`, `$65` | Below. |
| `TruncateFile` | unary | `$68`/`$6C`/`$69` | |
| `FileCRC32` | unary | `$68`/`$6D`…/`$69` | Over a range, in `max_crc` pieces. |

`WriteFile`:

- First message: `path`, `mode` (create new / truncate / open existing), `offset`, `totalSize`,
  flags `atomic` and `verify`. Later messages: data chunks.
- SNI responds with the bytes committed each time a `$6B` succeeds: real progress on the card, not
  what gRPC has buffered.
- Final response: size and CRC.
- `atomic`: write a temporary name, compare the CRC, rename over the real name with replace.

### 7.2 Existing `DeviceFilesystem`

- Proto unchanged; `services/grpcimpl/filesystem.go` unchanged. The switch to Remex is in the driver
  (section 6.4).
- `PutFile`/`GetFile` still move whole files; their doc comments should point new clients to
  `DeviceRemexFilesystem`.
- Fix the `DeviceRemex` doc comment that says "a file operation, for example, briefly leaves Remex";
  only the remaining legacy-only commands (`BootFile`, reset, INFO) do.

### 7.3 Tests

End-to-end in `services/grpcimpl` against `remexsim` (like `remex_test.go`):

- streamed read and write with progress;
- cancelling mid-stream (handle closed, temporary file removed);
- handle exhaustion with several clients at once (requests wait);
- a file operation during a running `WatchMemory` stream: no gap in events, no session reset;
- the existing `DeviceFilesystem` tests against both the legacy fake and `remexsim`.

`go.mod` still needs bumping to the snes-devices commit once pushed (works locally via `go.work`).

## 8. Order of work

1. ~~Spec (`REMEX.md` section 10, 14.1)~~: done, `e7b7c07`.
2. ~~snes-devices: `remexsim`, `remexfs.go`, `DeviceFilesystem` on Remex~~: done, `4572cb3` and
   `74b78b2` on `remex`. Path rules in `drivers/fxpakpro/remexpath`, with test vectors that
   `utils/remex_paths.json` here copies. remexsim's card is in memory only; the folder-backed
   option was left out, since the emulator now covers that.
3. ~~snes9x-emunwa: `sandbox_fs` and the opcodes; run `remextest.py` against it with a temporary
   root~~: done, `c3fe0e41` on `jsd-macos-gtk`. `remextest.py --fs --fs-root DIR` passes against
   it (macOS); the win32 build is untested. SD timing variables are `SNES9X_FXPAK_SD_NS` (per
   request) and `SNES9X_FXPAK_SD_BYTE_NS`.
4. ~~SNI: `DeviceRemexFilesystem` proto, service, capability, tests~~: done, sni `7e073f4` and
   snes-devices `c6048ef` on `remex`. `DeviceFilesystem` now returns device errors with their gRPC
   codes. The legacy fake's `DeviceFilesystem` tests stay in snes-devices (`fxpakpro` package);
   SNI's run against `remexsim` only.
5. ~~Firmware: RAM measurement, `_FS_LOCK` audit, `remexfs.c`, `remextest.py`~~: done on `jsd-fw`
   (see section 4.1). Not run on an FXPAK yet: the code was tested on a host
   (`src/utils/remexfs_host`) with the firmware's own FatFs and a FAT32 image, where
   `remextest.py --fs-only` passes, and both firmware variants build without warnings.
6. Hardware: throughput, watcher gaps during uploads, MSU-1 `BUSY`, `_FS_LOCK` regressions, pulling
   DTR mid-write and checking the card. Start with `utils/remextest.py PORT --fs` (from the menu and
   with a game running), then SNI's `DeviceRemexFilesystem` with a large upload while a
   `WatchMemory` stream runs. Things the host build could not cover: the card's real write speed
   (the 512-byte `f_write` pace), `$61` on a large card, a long name that CP1252 cannot represent
   (the short-name flag), card removal with handles open, and the firmware's own file use (menu,
   MSU-1 games, save states, cheats) now that `_FS_LOCK` is on.

Steps 2–5 were verified without hardware, as the rest of Remex was.

### 8.1 Hardware results, 2026-12-12

FXPAK Pro (MCU variant, mk3 or mk3-stm32, not recorded) on macOS over USB CDC, firmware built from
`remex` (hello `fw` = `$b14674cd`). Hello reports v1, 32 sets, 16 watchers,
pool 256, features `$00000001`. Card: 1874 MiB FAT32, 16 KiB clusters.

- **`remextest.py PORT`** from the menu: all memory, CMD space and error checks pass.
- **`remextest.py PORT --fs-only`** from the menu: all filesystem checks pass (54 path vectors,
  locking, read-only, 60-entry listings, handles closed by a reset with data kept). `$61` free space
  takes 230 ms on this card.
- **Upload and boot:** `alttp-us.sfc` (1 MiB) written to `/remex/alttp-us.sfc` with 4 KiB `$6B` writes,
  16 in flight: 2.98 s (343 KiB/s). `$6D` CRC-32 on the device in 64 KiB pieces: 1.07 s, matches
  zlib. Pipelined `$6A` read-back: 2.15 s (476 KiB/s), identical. Legacy `BOOT` of that file after
  `$00` exit started the game; the ROM header and WRAM frame counter confirmed it.
- **`--exe`** with ALTTP running: the NMI exec routine ran 59.7 times/s and stopped at `$2C00` = 0.
- **`--watch F5001A 0 0`**: 121 events in 2 s, every counter step 1, `skipped` 0.
  **`--watch F5001A 2 0`**: 31 events in 2 s, every step 4, `skipped` 0.
- **Latency:** a 16-byte inline read round trip is 23 ms in the menu (the menu loop's
  `sleep_ms(20)`, `snes.c`) and 0.5–6 ms (3.0 ms average) with a game running. In a game: 100
  pipelined 272-byte set reads in 103 ms; bulk 15 × 256-byte reads 466 KiB/s.
- **Watcher bandwidth per frame** (one `k = 0` watcher on `$F5001A`, a set of WRAM regions at
  `$F50000`, ALTTP in its intro, 8 s per size near the limit, 4 s elsewhere): every frame delivered up to **6656 bytes per frame**
  (60.1 events/s, 391 KiB/s). Above that frames are missed: 7168 B 96%, 7680 B 91%, 8192 B 86%,
  16 KiB 47%, 65280 B (the largest set, 255 regions) 14% of frames. Throughput levels off at about
  400–500 KiB/s, near the bulk read rate. The misses are most likely frames where the device was
  still busy with the previous event, which `REMEX.md` section 8.4 says are not reported in
  `skipped` (always 0): the host sees them only as gaps in `b`.

Not yet tested on hardware: the other MCU variant, `--fs` with a game running, uploads
while a watcher runs, MSU-1 `BUSY`, DTR drop mid-write, card removal, long non-CP1252 names, and
SNI's `DeviceRemexFilesystem` against the FXPAK.

### 8.2 Read bandwidth: legacy GET/VGET against Remex, 2026-12-12

Same FXPAK and firmware as 8.1, ALTTP running. Each test reads WRAM at `$F50000` back to back for
1.5–4 s; "per frame" is the largest size whose read finishes within one frame (16.64 ms), which uses
the whole link for that one read. Legacy reads are not frame-synchronized; the Remex watcher is.

| Method | Largest read per frame | 16 B read | Large reads |
|---|---|---|---|
| Legacy GET, `NORESP` + `64BDATA` | 7168 B (16.11 ms) | 3.33 ms | 549 KiB/s (128 KiB) |
| Legacy GET, response header, 512-byte blocks | 5120 B (16.12 ms) | 3.92 ms | 392 KiB/s (128 KiB) |
| Legacy VGET, 8 × 255, `NORESP` + `64BDATA` | 4080 B, two VGETs (13.68 ms) | 3.15 ms | 283 KiB/s |
| Remex `$20` set read | 6656 B (16.38 ms) | 3.14 ms | 483 KiB/s (65280 B) |
| Remex `$2F` inline, pipelined | 6656 B (16.37 ms) | 3.12 ms | 460 KiB/s (128 KiB) |
| Remex `$2F` inline, one at a time | 4096 B, two requests (14.43 ms) | 3.14 ms | 345 KiB/s |
| Remex `k = 0` watcher (8.1) | 6656 B, every frame | pushed | about 400–500 KiB/s |

- One small round trip costs about 3.1 ms in both protocols with a game running.
- Per byte, large legacy GETs with 64-byte blocks are about 12% faster than Remex (about 1.75 µs/B
  against 1.97 µs/B from the slopes between 8 KiB and 64 KiB). So the per-frame limit of Remex,
  pulled or pushed, is set by its per-byte cost in the firmware, not by the watcher. Not yet
  profiled: the copy into the CDC transmit ring (`CDC_TxWrite`) is a likely place to look.
- VGET is limited by its 2040-byte command; a Remex region set holds up to 255 regions (65280 B) in
  one request.

### 8.3 Profile of the send path, 2026-12-12

FXPAK Pro rev B (LPC1756, 96 MHz), firmware `remex` plus temporary DWT cycle counters (local branch
`remex-prof`, `6f94658`, read with a temporary opcode `$7E`; not for release). ALTTP running.
Section times exclude USB IRQ time unless marked; cycles per byte at 96 MHz.

| Cost | Remex `$20` set read | Legacy GET `NORESP` + `64BDATA` |
|---|---|---|
| FPGA read, `sram_readblock` (`FPGA_WAIT_RDY` per byte) | 156 cyc/B | 158 cyc/B |
| FPGA address setup, `set_mcu_addr` | 2.8 µs per 256-byte region (≈1 cyc/B) | 2.8 µs per 64-byte block (≈4 cyc/B) |
| Copy into the transmit ring, `CDC_TxWrite` | 21.7 cyc/B | none |
| Ring to packet copy in the USB IRQ, `cdc_tx_try` (without `USB_WriteEP`) | 14.7 cyc/B | none |
| `USB_WriteEP` | 7.2 cyc/B | 7.2 cyc/B |
| Total | about 203 cyc/B (2.11 µs/B) | about 178 cyc/B (1.85 µs/B) |

- The two ring copies (about 36 cyc/B) are the whole difference between the protocols (8.2's
  12%). Legacy reads the FPGA inside the USB IRQ straight into the 64-byte packet buffer.
- The FPGA read loop is about 77% of the cost in both protocols.
- **`sram_reliable()` takes 3.01 ms of every game loop pass** (`main.c`, 256 `sram_readlong`
  calls; 95% of an idle pass of 3.16 ms). It is why one round trip takes about 3.1 ms in both
  protocols, and why pipelined small requests cost about 400 µs each (8 per pass, 3.4 ms per
  pass). It runs only to drive the ready LED there; `snes_main_loop` calls it again for auto-save.
- A `k = 0` watcher at 6656 B: each event's read takes 12.4 ms, plus 3.0 ms of `sram_reliable`,
  plus USB IRQ time, which fills the 16.6 ms frame.
- Small regions: `CDC_TxWrite` has a fixed cost of about 9 µs a call (58 cyc/B at 16-byte
  regions), and `sram_readblock` about 4.5 µs plus `set_mcu_addr`'s 2.8 µs a call.

Expected gains, not yet measured: rate-limiting `sram_reliable()` in the game loop frees about
3 ms per pass (round trips well under 1 ms, about 1.4 KiB more per watcher frame). Reading the FPGA
straight into the ring and sending packets from the ring removes about 36 cyc/B (about 18%), for an
estimated 8–9 KiB per frame together.

### 8.4 After the send-path fixes, 2026-12-12

Commit `9346d85` (on `remex`): region reads go from the FPGA straight into the CDC transmit ring
(`CDC_TxReserve`/`CDC_TxCommit`), `cdc_tx_try` sends packets from the ring unless one wraps, and the
game loop runs `sram_reliable()` every 100 ms. Measured on the same FXPAK Pro with the profiling
build rebased onto it (`remex-prof` `95417b1`, version `1.11.2-rx-prof2`), ALTTP running.

| Measurement | Before (8.1–8.3) | After |
|---|---|---|
| Idle game loop pass | 3164 µs | 52 µs |
| 16-byte Remex read, round trip | 3.1 ms | 0.24–0.28 ms |
| 1000 pipelined 1-byte reads | 433 ms | 45 ms |
| Remex cycles per byte, large set reads | ≈203 | ≈180 (legacy GET ≈178) |
| `k = 0` watcher, every frame delivered | 6656 B | **8192 B** (8448 B: 97.5%) |
| `$20` set / pipelined inline read within one frame | 6656 B | 7680 B |
| Remex `$20` 65280 B reads | 483 KiB/s | 493 KiB/s |
| Legacy GET `NORESP` + `64BDATA` within one frame | 7168 B | 7680 B |
| Legacy GET with response header within one frame | 5120 B | 5120 B |
| Legacy VGET within one frame | 4080 B (2 VGETs) | 6120 B (3 VGETs) |
| Legacy VGET 16 B, round trip | 3.15 ms | 0.34 ms |

- What is left per byte is the FPGA read (about 160 cycles) plus `USB_WriteEP` (7); the
  ring-to-packet copy now happens only for packets that wrap.
- `remextest.py --exe --fs` (97 checks) passes with ALTTP running, the first `--fs` run during a
  game; `--watch F5001A 0 0` and `2 0` pass.
- The remaining limit is the FPGA read loop (`FPGA_WAIT_RDY` per byte, about 1.65 µs/B), shared by
  both protocols.

#### 8.4.1 Several watchers; legacy GET/VGET after the fixes

Same build. `k = 0` watchers on `$F5001A`, one region set each, the total size split evenly, 5 s
per row:

| Watchers | Largest total with every frame delivered | Over the limit |
|---|---|---|
| 1 | 8192 B | 8704 B: 94.6% of frames |
| 2 | 8192 B (2 × 4096) | 8704 B: 95.3% |
| 4 | 8192 B (4 × 2048) | 8704 B: 95%; 12288 B: 67%, about 8.3 KiB per frame |
| 8 | 8192 B (8 × 1024) | |
| 16 | 8192 B (16 × 512) | 8704 B: 94%; 9216 B: 89%; 12288 B: 67%, about 8.2 KiB per frame |

All 16 watchers fire every frame. How many watchers share the 8 KiB makes no difference. Past
the limit every watcher loses about the same share of frames, and `skipped` stays 0.

Legacy, same sweep as 8.2:

| Method | Within one frame | 16 B round trip | 128 KiB reads |
|---|---|---|---|
| GET `NORESP` + `64BDATA` | 7680 B (was 7168) | 0.92 ms (was 3.33) | 493 KiB/s (was 549) |
| GET with response header | 5120 B (unchanged) | 1.88 ms (was 3.92) | 362 KiB/s (was 392) |
| VGET 8 × 255 | 6120 B, 3 VGETs (was 4080) | 0.31 ms (was 3.15) | 436 KiB/s at 32 KiB (was 283) |

The lower large-read rates for GET come mostly from the profiling build: in its own counters
(8.3, 8.4) 10 × 64 KiB GETs took 1270 ms before the fixes and 1285 ms after. Measure again on a
build without profiling.

#### 8.4.2 Watcher events interleaved with immediate requests

Randomized test (seeded), 30 s per run. Four watchers on `$F5001A` (`w0`, `w1`, `w3` `k = 0`; `w2`
`k = 2` `n = 1`), each set made of random ROM regions, the counter byte and WRAM. At the same time
up to 12 (moderate) or 24 (heavy) requests are kept in flight, mixed at random from:

- inline and `$20` reads of random ROM regions, compared byte for byte with the ROM file
- WRAM reads
- `$51` CMD writes, each followed in the pipeline by a `$50` read-back
- `$01` hello with a nonce
- an unknown opcode with a payload (must give `BAD_OPCODE` and skip the payload)
- `$62` stat
- `w3` removed and registered again over and over

Both runs check every rule in section 11 of `REMEX.md`: responses arrive in order, frames never
interleave (the ROM data would show it), out-of-band `seq` goes up by exactly 1, and no event
arrives for a watcher outside its `$40`…`$41`/`$42` window.

- **Moderate** (watcher sets about 0.6–1 KiB each, about 2.1 KiB per frame): 21965 responses, all
  correct, all in order. `w0`/`w1` fired on every frame, `w2` every 4th frame with `b & 3 = 1`, no
  `seq` gaps. Every event's copy of the counter equals `b`.
- **Heavy** (sets about 3 KiB each, about 9 KiB per frame plus large immediate reads, more than the
  8 KiB budget): 2773 responses. Ordering, framing, data, `seq` and the register/remove rules all
  held. Frames were missed (`skipped` stayed 0). **The set data is often from a later frame than
  `b`:** the event's own copy of the counter read `b + 1` for 5% of `w0` events, 25% of `w1`, 50%
  of `w2` and 78% of `w3`, and `b + 2` for 1.4% of `w3`. Watchers that fire on the same frame are
  read one after another in `wid` order, so when their sets together take longer than a frame,
  the later ones read later frames' data. `REMEX.md` does not say this.

### 8.5 Without profiling, watcher rule "option 2", 2026-12-13

FXPAK Pro rev B (LPC1756), firmware `1.11.2-rx3` = `remex` `32dec34` (the send-path fixes of 8.4
plus the watcher rule of `REMEX.md` 8.4 as of that commit: `b` read again after every event, passed
frames counted as skips), no profiling code. ALTTP running (booted with legacy BOOT). Same scripts
as 8.2–8.4. `remextest.py` memory tests pass (100 pipelined 272-byte reads in 52 ms, 50 sequential
16-byte reads 0.27 ms each, bulk 524 KiB/s).

ALTTP's counter `$7E001A` is bumped by the game's main loop and stops on lag frames: it ran at
58.8–59.2 per second in the intro, so "frames" below counts steps of the counter.

| Measurement | 8.4 (profiling build) | `1.11.2-rx3` |
|---|---|---|
| 16-byte Remex read, round trip | 0.24–0.28 ms | 0.21 ms (`$20` set), 0.27 ms (inline, one at a time) |
| One `k = 0` watcher, every frame delivered | 8192 B | **8704 B** (10 s runs; 9216 B: 95%) |
| `$20` set / pipelined inline read within one frame | 7680 B | **8448 B** (16.35 / 16.52 ms; 8704 B: 16.95 ms) |
| Inline reads one at a time, within one frame | | 7680 B (8192 B: 16.98 ms) |
| `$20` 65280 B reads | 493 KiB/s | 520 KiB/s |
| Pipelined inline 128 KiB reads | | 512 KiB/s |
| Legacy GET `NORESP` + `64BDATA` within one frame | 7680 B | **8192 B** (16.56 ms) |
| Legacy GET `NORESP` + `64BDATA`, 16 B / 128 KiB | 0.92 ms / 493 KiB/s | 0.91 ms / 518 KiB/s |
| Legacy GET with response header within one frame | 5120 B | **5632 B** (16.26 ms) |
| Legacy GET with response header, 16 B / 128 KiB | 1.88 ms / 362 KiB/s | 1.83 ms / 373 KiB/s |
| Legacy VGET within one frame | 6120 B (3 VGETs) | 6120 B (8160 B: 17.34 ms) |
| Legacy VGET, 16 B / bulk | 0.31 ms / 436 KiB/s | 0.31 ms / 459 KiB/s |

The gains over 8.4 come from dropping the profiling counters. Both protocols remain limited by
the FPGA read loop, about 500 KiB/s.

**`skipped` works on hardware.** One `k = 0` watcher, 10 s per size: every missed counter step was
reported in `skipped` (16384 B: 117 missed, 118 skipped; 65280 B: 254 missed, 255 skipped; 12288
B: 81 / 82; 9216 B: 13 / 14; the differences of one are the ends of the window).

**Several watchers on the same counter lost frames earlier than with the old rule:**

| Watchers | Every frame delivered | Over that (average / lowest watcher) |
|---|---|---|
| 1 | 8704 B | 9216 B: 95% |
| 2 | 7168 B (2 × 3584) | 8192 B: 99.5%; 8448 B: 98.2% / 96.4% |
| 4 | 6144 B | 7168 B: 99.0% / 96.4%; 8192 B: 97.7% / 93.8%; 12288 B: 71% |
| 16 | about 4–5 KiB | 5120 B: 99.7%; 6656 B: 99.1% / 96.8%; 8192 B: 97.0% / 93.7%; 12288 B: 70% |

16 × 16 B, 16 × 256 B and 2 × 1024 B were clean (99.8%, the window's ends). With the old rule (b
read once per pass, 8.4.1) 16 × 512 B = 8192 B arrived on every frame. Likely cause: a late watcher
in a long pass re-reads `b` 10–14 ms after the counter changed, and because the game bumps the
counter at uneven times, it sometimes has already moved twice, which counts a skip. The old rule
hid this by sending the pass's single `b` with data read later (8.4.2).

**Change after these measurements:** watchers that share `b_addr` share one read of `b` per pass
again, and `b` is read again only when at least 16 ms have passed since that read (SysTick time,
`REMEX_WATCH_REREAD_MS`), that is, only when a frame may have been missed. `REMEX.md` 8.4 now says
that an event's set may be read up to 16 ms after its `b`.

Measured as `1.11.2-rx4` (`1ca93c8`), same setup, 10 s per row. One watcher is unchanged (8704 B
every frame; 9216 B 95.0%, 12288 B 71.5%, 16384 B 53.8%, 65280 B 13.6%; `skipped` again matches
the missed steps). Several watchers on `$F5001A` (average / lowest watcher):

| Watchers | Total | rx3 | rx4 |
|---|---|---|---|
| 16 | 6144 B | 99.3% / 96.6% | 99.9% / 99.8% |
| 16 | 7168 B | 98.3% / 93.9% | 100% |
| 16 | 8192 B | 97.0% / 93.7% | 99.9% / 99.8% |
| 16 | 8704 B | 95.7% / 83.3% | 98.4% / 98.4% |
| 16 | 9216 B | 93.3% | 94.5% |
| 16 | 12288 B | 70% | 72% |
| 4 | 8192 B | 97.7% / 93.8% | 100% / 99.8% |
| 4 | 8704 B | 97.2% | 100% |
| 2 | 8448 B | 98.2% / 96.4% | 100% |
| 2 | 8704 B | 97.5% | 100% |

(99.8–99.9% is the ends of the window.) 2 and 4 watchers now get every frame up to 8704 B, like one
watcher; 16 watchers up to 8192 B (8704 B: 98.4%, probably the cost of 16 event headers). Over the
limit all watchers lose the same frames (lowest = average). Not measured: how often a late
watcher's set is from the frame after its `b` (the 8.4.2 test with the counter in each set).

## 9. Open questions

1. Uploads during MSU-1 playback: `BUSY` (spec default) or throttled SD access?
2. A Remex boot opcode, so `BootFile` stops leaving the session.
3. A root-folder setting in the emulator's GTK and win32 frontends.
4. Does the menu need a nudge to re-read a folder the host changed while it was displayed?
