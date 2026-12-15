# USB protocol extensions

Status: **draft for review**. Based on firmware v1.12.0. Implemented on branch `usb-ext` and tested on
an FXPAK Pro (Mk.III); the STM32 build compiles but is untested.

Additions to the `USBA` command protocol (`src/usbinterface.c`):

- **Filesystem opcodes** `$10 STAT`, `$11 CRC32`, `$12 TRUNCATE`, `$13 SETINFO`, and the `EXT` flag
  (`$20`) on file-space `GET`, `PUT` and `MV`: ranged reads and writes, move to another folder with
  optional replace.
- **SRAM control** `$14 SRAM`: auto-save override and save on request.
- **Watch sessions** `$15 WATCH`, `$16 WATCH_GET`, `$17 WATCH_PUT`, `$18 WATCH_END`: the device sends
  chosen memory regions unprompted each time an SNES-side counter byte reaches a chosen value, and
  serves many-region reads and writes with 64-byte commands and unpadded replies.
- **Recovery**: closing the port, a USB reset or a BREAK resets all command state (section 11.1).

Existing opcodes behave as before. Hosts detect support from `INFO` (section 4).

## 1. Motivations

- **Frame-synchronous reads.**
  - Polling with `GET`/`VGET` on a timer lands several reads in one frame or none, each a round trip.
  - A watch reads once per frame when the game says the frame is done, and sends without being asked.
- **Many scattered regions.** `VGET`/`VPUT` carry at most 8 regions of 255 bytes; `$16 WATCH_GET` and
  `$17 WATCH_PUT` carry up to 126 regions of 256 bytes.
- **File details.**
  - `$10 STAT` gives one file's or folder's size, modification date and time, and attributes,
    without listing its parent folder. (`LS` with its flag byte, new in v1.12.0, gives the same
    details for every entry of a folder.)
  - With `EXT` it also reports the card's size and free space, so a host can check an upload fits.
- **Reliable file transfer.** Resume an interrupted upload, verify it without reading it back, and
  move it into place.
- **SRAM saving.**
  - Auto-save checksums all of SRAM on every game-loop pass.
  - A host streaming memory every frame can turn it off and save when it chooses.

## 2. Results

Measured on an FXPAK Pro (Mk.III, rev B) with ALTTP running, on this branch (v1.12.0 firmware and
FPGA cores). Legacy figures are stock firmware on the same device (v1.11.2; v1.12.0 is no faster).

| | Legacy `VGET` | Legacy `GET` (`NORESP` + `64BDATA`) | Watch (`$15 WATCH`) | `$16 WATCH_GET` |
|---|---|---|---|---|
| Read within every frame (60 Hz) | 4080 B (2 commands) | 7168 B, one range | **9216 B**, up to 256 regions | |
| 16-byte read, round trip | 3.15 ms | 3.33 ms | none: pushed at the frame | **0.27 ms** |
| Regions per command | 8 × 255 B | 1 | 256 per session | 126 × 256 B |
| Missed frames | not detectable | not detectable | counted in `skipped` | |

A watch delivers 2.3 times what `VGET` polling reads per frame, on the frame the game finished,
with no request from the host; about 9 KiB per frame (540 KB/s) is the device's ceiling, however many
watchers share it. Small reads are 12 times faster.

The extensions alone do not reach these numbers. Three small changes to existing code are needed:
the game loop's `sram_reliable()` LED check (3 ms) runs every 100 ms instead of on every pass, which
every command waited behind; its CIC debug print (a 10 ms USB stall every 250 ms) is removed; and the
Mk.III SPI read loops are aligned to flash accelerator lines. Within the extensions, 64-byte commands
with packed records, and records of one pass sharing USB blocks, carry the rest.

| Change | Without it |
|---|---|
| `sram_reliable()` every 100 ms | 16-byte round trip 3.1 ms instead of 0.27 ms; 3 ms of every 16.6 ms frame lost |
| CIC debug print removed | a watch on a short-lived handshake byte misses 4–17 frames in 300, unreported, instead of 0 |
| SPI loop alignment | ceiling about 510 KB/s instead of 540; 9216 B per frame 96% delivered instead of 100% |
| 64-byte commands, packed records | `$16 WATCH_GET` round trip 0.84 ms instead of 0.25 ms |
| Records sharing USB blocks | 16 watchers × 576 B: 77% of frames delivered instead of 100% |

## 3. Firmware changes (for reviewers)

The existing USB infrastructure is not reworked: the CDC and USB hardware layers, the interrupt
path, and the menu, game and MSU-1 loops are unchanged except as listed.

**Protocol extensions** (commit "Add USB protocol extensions"):

- **`src/usbext.c`, `src/usbext.h`** (new):
  - Opcodes `$10 STAT` to `$18 WATCH_END`, the `EXT` branches, the `INFO` fields, and the watch
    session (watcher state, evaluation, records)
  - Records go out from the main loop through `send_buffer` and `CDC_block_send`, like responses
  - The data phases of `$15 WATCH`, `$17 WATCH_PUT` and `PUT`+`EXT` go to `usbext.c`
  - `GET`+`EXT` reuses the `GET` data path from an offset
- **`src/usbinterface.c`**:
  - New opcodes and the `EXT` flag in the opcode list
  - A call into `usbext.c` at the top of `usbint_handler_cmd`:
    - It takes opcodes `$10 STAT` and up, file-space `GET`/`PUT`/`MV` with `EXT`, and every command
      while a session is open
    - Anything else falls through to the existing code
  - A watch session state serviced from `usbint_handler`, not counted by `usbint_server_busy()`, so
    commands are still received during a session
  - Extension data phases:
    - `usbint_recv_block` asks `usbext.c` whether a command has a data phase and routes those blocks
      to it
    - `usbint_ext_data()` runs that phase with the same lock state `PUT` uses
    - During a session, `PUT` and `VPUT` get no data phase
  - A received-command counter, so the end of an extension command does not reset the state of a
    command that arrived meanwhile (after `PUT`+`EXT` the host sends its next command without waiting)
  - Recovery, on DTR drop or USB reconfigure:
    - The receive side resets at once in the IRQ (`usbint_reset_rx`)
    - `usbint_check_connect` resets the server state, abandons a send in progress (a generation
      counter checked by `usbint_send_block`), ends the session and clears the auto-save override
    - Packets are dropped until one begins with `'USBA'`; a drop counter catches a close and reopen
      between two checks
    - `usbint_handler_dat`'s position is reset (a `GET` after one cut short read from the old
      position)
    - A `GET` block the IRQ could set up just before the reset is discarded (it blocked every later
      reply)
  - 64-byte command blocks for `$16 WATCH_GET`, `$17 WATCH_PUT` and `$18 WATCH_END` with `EXT`
  - The `INFO` fields of section 4
- **`src/cfg.c`, `src/snes.c`, `src/msu1.c`**: the auto-save override, and resetting the auto-save
  baseline after a requested save.
- **`src/usbuser.c`**: `USB_Configure_Event` calls `usbint_bus_reset()`.
- **BREAK**:
  - `CDC_SendBreak` (`src/cdcuser.c`) calls `usbint_break()`
  - The restart for a long break runs in `SysTick_Hook` (previously unused), a tick after the request
    is acknowledged
  - `src/usbdesc.c` sets `SEND_BREAK` in the ACM descriptor's `bmCapabilities`, which some host
    drivers check
  - `CDC_BulkOut_drop` discards unread OUT packets on close, reconfigure and BREAK
- **Sending records**:
  - `CDC_block_send` treats the IN endpoint as free once the last packet is written to it, not sent,
    and on the LPC1756 its readiness check reads another endpoint
  - Under load a third packet overwrote one of the two endpoint buffers
  - So `usbext.c` starts a send only when both IN buffers are empty (checked with the USB IRQ off)
  - Records from one evaluation pass share 512-byte blocks

**Fixes to existing code**, each its own commit:

- `CDC_block_send` race:
  - It set up a transfer before disabling the USB IRQ
  - A leftover IN interrupt in between marked the new transfer finished, and the next send replaced it
  - The IRQ is now disabled first
- `CDC_BulkOut_resume` (v1.12.0):
  - It re-enabled the USB IRQ even when the packets it read completed a command with a data phase,
    for which `usbint_recv_flit` had just turned it off
  - It now leaves the IRQ off then (`usbint_rx_dat()`)
- `VGET`/`VPUT` with fewer than 8 regions read bytes 64–67 of the command buffer, past the 64-byte
  command, as a 9th region.
- `src/main.c` game loop:
  - `sram_reliable()` (about 3 ms; it only drives the LED there) runs every 100 ms instead of every
    pass
  - The CIC state debug print every 250 ms is commented out (`get_cic_state()` busy-samples for about
    10 ms)
  - Both delayed every USB command; the second made watches miss short-lived counter values without
    counting them as skipped
- Mk.III: `sram_readblock` and `spi_rx_byte` are aligned to 16 bytes so their busy-wait loops do not
  straddle flash accelerator lines (about 67 ns per byte slower when they do, depending on layout).

## 4. Detection and limits (`INFO`)

`INFO` gains these fields, in bytes that were 0:

| Offset | Size | Field |
|---|---|---|
| 12 | 4 | `ext_caps u32`: capability bits (below) |
| 388 | 1 | `ext_version u8`: 1 |
| 389 | 1 | `max_watchers u8`: watchers per session (16) |
| 390 | 2 | `max_regions u16`: regions per session, all watchers together (256) |
| 392 | 4 | `max_crc u32`: most bytes per `$11 CRC32` request (65536) |
| 396 | 4 | reserved, 0 |

| `ext_caps` bit | Feature |
|---|---|
| 0 | `$10 STAT`, `$11 CRC32`, `$12 TRUNCATE`, `$13 SETINFO` (section 6.1) |
| 1 | `EXT` on file-space `GET`, `PUT`, `MV` (section 6.2) |
| 2 | `$14 SRAM` (section 8) |
| 3 | Watch sessions, `$15 WATCH` to `$18 WATCH_END` (section 5) |
| 4 | BREAK resets command state (section 11.1) |
| 5–31 | reserved, 0 |

Check the bit before using a feature: older firmware ignores `EXT` (a ranged `GET` silently reads from
the start of the file). Values in parentheses are this firmware's; hosts must use the reported ones.

## 5. Watches and watch sessions

A **watcher** reads one byte `b` at `b_addr`. When `b` matches `n` modulo 2^`k`, the device reads the
watcher's regions and sends them as an **event**. Intended use: SNES code increments a counter once
per frame after the frame's work, and `b_addr` points at its low byte; the watcher then fires every
2^`k` frames at phase `n`. A game's own frame counter often works.

A session starts with `$15 WATCH` and ends with `$18 WATCH_END`. While it is open the device sends only
**records** (section 5.3) and accepts only `$16 WATCH_GET`, `$17 WATCH_PUT` and `$18 WATCH_END`.

### 5.1 Evaluation

During a session the device evaluates watchers, in index order, whenever its main loop services USB
(menu, game, MSU-1 and system information loops). For each watcher:

1. Read `b`.
   - Watchers with the same `b_addr` share one read per pass, unless 16 ms or more have passed since
     it (earlier events took that long).
   - An event's regions can therefore be read up to 16 ms after its `b`; include `b_addr` among the
     regions to get both from the same frame.
2. If `b` equals the stored value, do nothing.
3. Otherwise:
   - Each value strictly between the stored value and `b` (counting up modulo 256) that matches is a
     **skip**
   - `b` is stored
   - If `b` matches, the watcher **fires**: the device reads the regions and sends an event
   - If the IN endpoint still holds data handed to it 2 ms or more earlier (the host is behind), it
     sends nothing and counts a skip instead

The skip count saturates at 255 and resets with each event. With a counter that increments once per
frame, every matching frame is delivered or counted, as long as fewer than 256 frames pass between
evaluations (SD writes, SRAM saves and other events delay evaluation). With any other `b`, the watcher
fires on every change to a matching value but skip counts are meaningless.

When the session opens, each `b` is read and stored without firing.

**Bandwidth.** Events, `$16 WATCH_GET` and `$17 WATCH_PUT` share the device's USB throughput, about
9 KiB per 60 Hz frame (about 540 KB/s on an FXPAK Pro). Beyond that, events are skipped and counted.
No budget is enforced; hosts combining several clients' watches should keep each frame's total below it.

### 5.2 `$15` WATCH

`space` = 1 (SNES). Flags: `64BDATA` sets this command's data block size; `EXT` makes the session's
records **packed** (recommended); without `EXT`, records are padded to `B` = 64 with `64BDATA`,
else 512. `NORESP` must not be set.

| Offset | Size | Field |
|---|---|---|
| 7 | 1 | `W u8`: watchers, 0 to `max_watchers` |
| 8 | 2 | `N u16`: total regions, 0 to `max_regions` |
| 10 | 6 × `W` | watcher entries |
| 10 + 6`W` | 4 × `N` | region entries (section 9), all watchers' in watcher order |

| Watcher entry offset | Size | Field |
|---|---|---|
| 0 | 3 | `b_addr u24` |
| 3 | 1 | `k u8`, 0–8 |
| 4 | 1 | `n u8`, < 2^`k` |
| 5 | 1 | `R u8`: this watcher's region count; the `R`s sum to `N` |

Watcher `i`'s ID is `i`. A watcher may have no regions. `W` = 0 opens a session for `$16 WATCH_GET` and
`$17 WATCH_PUT` only.

The command is one stream of 10 + 6`W` + 4`N` bytes: the command block, then data blocks (size per
`64BDATA`, last one padded) if longer. Entries may span blocks. The host always sends the blocks `W`
and `N` call for, even if out of range. The device validates after receiving everything and sends a
response block with size 0; `OK` means the session is open.

Errors (no session): `BAD_ARGUMENT` (`W`, `N`, the `R` sum, `k`, `n`, a region past `$FFFFFF`, `space`).

### 5.3 Records

Packed records follow each other with no padding. Padded records start on a `B`-byte boundary and are
zero-padded to a multiple of `B`. Each begins with a 4-byte header:

| Tag | Record | Bytes 1–3 | Then |
|---|---|---|---|
| `$01` | event | `wid`, `b`, `skipped` | the watcher's region data |
| `$02` | end (reply to `$18 WATCH_END`) | 0, 0, 0 | nothing |
| `$03` | reply to `$16 WATCH_GET` | status, 0, 0 | with `OK`, the region data |
| `$04` | reply to `$17 WATCH_PUT` | status, 0, 0 | nothing |
| `$05` | rejected | opcode received, `$83 REJECTED`, 0 | nothing |

`skipped` counts skips since the watcher's previous event. The host knows each record's length from
its own commands. No tag is `'U'` (`$55`), so records are distinguishable from response blocks.
Packed records are faster: a short final packet completes the host read at once, where a padded
record ends on a full packet plus a zero-length packet.

Ordering: the `$15 WATCH` response precedes all records; records never interleave; replies (`$02`–`$05`)
come in command order; no event follows the `$02` end record.

### 5.4 Short commands

With `EXT`, `$16 WATCH_GET`, `$17 WATCH_PUT` and `$18 WATCH_END` use **64-byte command blocks**, as
`VGET`/`VPUT` do. Fields keep their offsets and end at byte 63, so a short command carries at most
14 regions. Both sizes may be mixed in a session. Median round trip of a 16-byte `$16 WATCH_GET` in a
running game: 0.84 ms (512-byte command, padded `B` = 64), 0.75 ms (512, packed), 0.27 ms (64, padded),
0.25 ms (64, packed).

### 5.5 `$16` WATCH_GET

| Offset | Size | Field |
|---|---|---|
| 5 | 1 | `space`: 1 (SNES) or 3 (CMD) |
| 6 | 1 | flags: `EXT` = 64-byte command |
| 7 | 1 | `count u8`: 1–126 (1–14 with `EXT`) |
| 8 | 4 × `count` | region entries |

Reply: a `$03` record with all regions' data concatenated (at most 32256 bytes).
Errors (record status): `BAD_ARGUMENT` (`count`, `space`, a region out of range).

### 5.6 `$17` WATCH_PUT

| Offset | Size | Field |
|---|---|---|
| 5 | 1 | `space`: 1 (SNES) or 3 (CMD) |
| 6 | 1 | flags: `64BDATA` = data block size `D` 64 (else 512); `EXT` = 64-byte command |
| 7 | 1 | `count u8`: 1–126 (1–14 with `EXT`) |
| 8 | 4 × `count` | region entries |
| 8 + 4`count` | … | data |

The data (all regions' bytes in order) fills the rest of the command block, then continues in
`D`-byte data blocks, last one padded. The device writes each region as it arrives, then sends a `$04`
record. A malformed command writes nothing and gets `$04` with `BAD_ARGUMENT` after the data phase;
the host always sends the blocks `count` and the sizes call for (none if `count` is 0 or too large).

### 5.7 `$18` WATCH_END and other opcodes

`$18 WATCH_END` ends the session; the device sends a `$02` end record, then only ordinary responses.

In a session the host sends one command at a time and waits for its record (events may come first).
Any other opcode, including `INFO` and `$15 WATCH`, is not executed: the device sends a `$05` record and
the session stays open. Do not send the data of a rejected `PUT`/`VPUT`; stray blocks are discarded as
they do not begin with `'USBA'`.

Outside a session, `$16 WATCH_GET`, `$17 WATCH_PUT` and `$18 WATCH_END` get a response block with
`NOT_AVAILABLE`; do not send `$17 WATCH_PUT`'s data then.

The session also ends, without a `$02` end record, when the port closes, or when a record cannot be
sent for 1 s because the host is not reading (the host should then close and reopen the port).

## 6. Filesystem

All with `space` = 0 and the path at byte 256. `NORESP` must not be set.

### 6.1 Filesystem opcodes

One 512-byte command; the result is in the response block, whose size field is 0. No data phase.

#### `$10` STAT

| Response offset | Size | Field |
|---|---|---|
| 6 | 4 | `size u32`; 0 for a folder |
| 10 | 2 | `fdate u16`: FAT date of last modification |
| 12 | 2 | `ftime u16`: FAT time of last modification |
| 14 | 1 | `attr u8`: FAT attributes |
| 16 | 4 | `cluster_bytes u32` (`EXT` only, else 0) |
| 20 | 4 | `total_clusters u32` (`EXT` only, else 0) |
| 24 | 4 | `free_clusters u32` (`EXT` only, else 0) |

Dates and times are local, per the FXPAK clock. For `/`, `attr` is `$10` (folder) and `size`, `fdate`, `ftime`
are 0. The first `EXT` request after mount can take seconds.

Errors: `FR_NO_FILE`, `FR_NO_PATH`, `FR_INVALID_NAME`, `FR_NOT_READY`, `BAD_ARGUMENT` (path not NUL-terminated).

#### `$11` CRC32

| Command offset | Size | Field |
|---|---|---|
| 8 | 4 | `offset u32` |
| 12 | 4 | `crc_in u32` |
| 252 | 4 | `length u32`, at most `max_crc` |

Response: `crc u32` at offset 6, equal to zlib's `crc32(crc_in, data, length)`. Chain requests by
passing each result as the next `crc_in`; start with 0. `length` 0 returns `crc_in`.

Errors: `BAD_ARGUMENT` (`length` > `max_crc`, or past end of file), `FR_NO_FILE` (also a folder), other `FRESULT`s.

#### `$12` TRUNCATE

Shorten a file to `size u32` (bytes 252–255), which must not exceed its current size.

Errors: `BAD_ARGUMENT` (`size` too large), `FR_NO_FILE` (also a folder), `FR_DENIED`, other `FRESULT`s.

#### `$13` SETINFO

| Command offset | Size | Field |
|---|---|---|
| 8 | 1 | `flags u8`: bit 0 = set `fdate`/`ftime`, bit 1 = set attributes; others 0 |
| 9 | 2 | `fdate u16` |
| 11 | 2 | `ftime u16` |
| 13 | 1 | `attr u8`: new values of the bits in `attr_mask` |
| 14 | 1 | `attr_mask u8`: only `$01`, `$02`, `$04`, `$20` |

Values are stored as given. Errors: `BAD_ARGUMENT` (`flags`, `attr_mask`), `FR_NO_FILE`, `FR_NO_PATH`,
other `FRESULT`s.

### 6.2 `GET`, `PUT` and `MV` with `EXT`

#### `GET` + `EXT`: read part of a file

| Command offset | Size | Field |
|---|---|---|
| 8 | 4 | `offset u32` |
| 252 | 4 | `length u32`; 0 = to end of file |

The response size is min(`length`, file size − `offset`), sent as for `GET`; none on error or size 0.

Errors: `BAD_ARGUMENT` (`offset` > file size), `FR_NO_FILE` (also a folder), other `FRESULT`s.

#### `PUT` + `EXT`: write part of a file

| Command offset | Size | Field |
|---|---|---|
| 8 | 4 | `offset u32`, at most the current size (0 for a new file) |
| 252 | 4 | `size u32`: data bytes that follow |

Opens without truncating (creates if missing) and writes at `offset`, extending the file as needed.
No gaps are allowed, since FAT would fill them with stale card contents. As for `PUT`, the response
precedes the data phase and the host always sends the data; after an error it is discarded. SD errors
during the data phase (full card) cannot be reported: the device stops writing. Verify with
`$10 STAT` and `$11 CRC32`.

Errors: `BAD_ARGUMENT` (`offset` > size), `FR_DENIED` (read-only or a folder), other `FRESULT`s.

#### `MV` + `EXT`: move or rename

| Command offset | Size | Field |
|---|---|---|
| 7 | 1 | `flags u8`: bit 0 = replace an existing destination file; others 0 |
| 8 | 244 | destination full path, NUL-terminated (≤ 243 bytes) |
| 256 | 256 | source path, NUL-terminated |

The destination folder must exist; only the directory entry moves. With bit 0, an existing
destination *file* is removed first; not atomic (if the move then fails, it is gone). A destination
folder is never replaced. Source equal to destination gives `FR_EXIST` and removes nothing.

Errors: `BAD_ARGUMENT` (`flags`), `FR_EXIST` (destination exists and bit 0 clear, or it is a folder),
`FR_NO_FILE`, `FR_NO_PATH`, `FR_DENIED`, other `FRESULT`s.

## 7. The `EXT` flag

`EXT` is flag `$20`, previously unused. Without it every opcode behaves as before.

| Opcode | Effect of `EXT` |
|---|---|
| `GET` (file space) | read from `offset` (section 6.2) |
| `PUT` (file space) | write at `offset` without truncating (section 6.2) |
| `MV` (file space) | destination is a full path; optional replace (section 6.2) |
| `$10 STAT` | adds volume size and free space (section 6.1) |
| `$15 WATCH` | packed records (section 5.2) |
| `$16 WATCH_GET`, `$17 WATCH_PUT`, `$18 WATCH_END` | 64-byte command block (section 5.4) |

For these, byte 5 of the response is a status code (section 9.1).

## 8. `$14` SRAM

`space` ignored. Result in the response block, size 0.

| Offset | Size | Field |
|---|---|---|
| 7 | 1 | `mode u8`: 0 = auto-save off, 1 = auto-save on, 2 = clear the override (follow the config), 3 = save SRAM now |

Response: `state u8` at offset 6: bit 0 = auto-save on, bit 1 = override active.

The override replaces `enable_autosave` for the game loop's and MSU-1 loop's auto-save (MSU-1 still
needs `enable_autosave_msu1`). It does not affect the save on reset or return to menu, is never written
to the config file, and is cleared when the port closes, so a crashed host cannot leave auto-save off.

Mode 3 responds after the save is written (about 100 ms); on success the auto-save baseline is
updated so the same data is not saved again.

Errors: `BAD_ARGUMENT` (`mode` > 3). Mode 3: `NOT_AVAILABLE` (no game, or no SRAM), `BUSY` (MSU-1
streaming), an `FRESULT` (save failed).

## 9. Conventions

- Framing is unchanged. Short (64-byte) command blocks are used by `VGET`/`VPUT` and, with `EXT`, by
  `$16 WATCH_GET`, `$17 WATCH_PUT` and `$18 WATCH_END`.
- **New multi-byte fields are big-endian**, like the existing size and offset fields.
- Paths: NUL-terminated at byte 256, same encoding as the existing file opcodes, at most 255 bytes.
- **Region entry** (4 bytes): `size u8` (0 = 256), then `addr u24`.
  - This is `VGET`'s order, but in `VGET` size 0 marks an unused entry.
  - Addresses are those of `GET`/`PUT` in the SNES space (`space` = 1; must not extend past
    `$FFFFFF`).
  - For `$16 WATCH_GET` and `$17 WATCH_PUT` only, the CMD space is also allowed (`space` = 3; must
    not extend past `$FFFF`).

### 9.1 Status codes

For the new opcodes and for `EXT` commands, byte 5 of a response (byte 1 of a `$03`/`$04` record) is:

| Code | Name | Meaning |
|---|---|---|
| `$00` | `OK` | Success. |
| `$01`–`$13` | FatFs `FRESULT` | The SD card operation failed (`FR_DISK_ERR` = 1 … `FR_INVALID_PARAMETER` = 19, as in the firmware's FatFs). |
| `$80` | `BAD_ARGUMENT` | A field, count or region is out of range. |
| `$81` | `NOT_AVAILABLE` | Not possible now (no game, no SRAM, no card, no session). |
| `$82` | `BUSY` | Temporarily not possible (MSU-1 streaming). Retry later. |
| `$83` | `REJECTED` | Opcode not allowed in a watch session (`$05` record). |

Hosts that only test against 0 keep working.

## 10. Example: uploading a file safely

1. `INFO`: check `ext_caps` bits 0 and 1. End any open watch session with `$18 WATCH_END`.
2. `PUT` (no `EXT`) the whole file to `/roms/.game.sfc.tmp`.
3. If interrupted: `$10 STAT` the temporary file for its size `s`, then `PUT`+`EXT` from `offset` = `s`.
4. `$11 CRC32` the temporary file in pieces of up to `max_crc` bytes, chaining `crc_in`; compare with
   the host's CRC.
5. Optionally `$13 SETINFO` to copy the host file's modification time.
6. `MV`+`EXT` with bit 0 set, from `/roms/.game.sfc.tmp` to `/roms/game.sfc`.
7. Reopen a watch session if needed.

## 11. Effect on the running firmware

- All new opcodes run in the main loop, as existing ones do. While one runs:
  - The game loop does not service the reset button, auto-save or MSU-1 buffering
  - Watches skip frames (counted)
- Long operations: the first `$10 STAT`+`EXT` after mount (FatFs counts free clusters; can take
  seconds), `$11 CRC32` (up to `max_crc` bytes from the card), `$14 SRAM` mode 3 (an SRAM save, about
  100 ms), and `PUT`+`EXT` (SD writes).
- While MSU-1 streams from the card, file opcodes may return `BUSY`.
- Writing a running game's save file has no effect:
  - The next SRAM save overwrites it
  - Write SRAM (`$E00000`) and use `$14 SRAM` mode 3 instead

### 11.1 Recovery

Closing the port (DTR drop) or reconfiguring the device (replug, bus reset) returns it to idle:
partial command or data blocks are discarded, a data phase in progress ends (a file being written is
closed with what was received), a send in progress is abandoned, a watch session ends without a
`$02` end record, and the auto-save override is cleared. After reopening, the device ignores packets
until one begins with `'USBA'`.

A command received but not started when the port closes may be lost: after a `NORESP` command such
as `POWER_CYCLE`, wait about 100 ms before closing. No command sequence, complete or cut short, leaves
the device unable to accept commands after a close and reopen; a host that loses sync just does that.

With `ext_caps` bit 4, a **BREAK** (CDC `SEND_BREAK`; `tcsendbreak()`, `TIOCSBRK`/`TIOCCBRK`,
pyserial `break_condition`) does the same without closing the port:

- The reset happens when the break starts.
  - OUT data arriving during the break and for 30 ms after is dropped (the break travels on the
    control pipe and can overtake data).
- Data sent before the break may still arrive: after it ends, discard input until 100 ms of silence.
- A break of 1 s or longer restarts the device, as `POWER_CYCLE` does, when it ends.
  - This works while the main loop is stuck, as long as the USB IRQ runs.
  - Reopen the port after a few seconds.

## 12. Resources

Measured on the Mk.III (LPC1756) build:

| Resource | Cost |
|---|---|
| Flash | 5.3 KB |
| RAM, watch session (16 watchers, 256 regions; AHB RAM) | 1.3 KB |
| RAM, other | 56 bytes |
| Send buffer | none added; records use the existing `send_buffer` |

## 13. Example: a watch session on the wire

From o2's ALTTP client. Its ROM patch increments a frame counter at SNES `$70:700E` (FXPAK `$E0700E`)
once per frame, after the frame's work. Two watchers fire on that counter: one every frame, one every
8th frame for a larger region. Bytes are hex; regions are `size addr`.

Host opens the session (`$15 WATCH`, flags `$A0` = `EXT` | `64BDATA`); 34 bytes, zero-padded to one
512-byte command block:

```
55 53 42 41  15  01  A0      'USBA'  WATCH  space=SNES  flags=EXT|64BDATA
02  00 03                    W=2 watchers, N=3 regions
E0 70 0E  00 00  02          watcher 0: b_addr=$E0700E  k=0 n=0  (every frame)        R=2
E0 70 0E  03 07  01          watcher 1: b_addr=$E0700E  k=3 n=7  (counter & 7 == 7)   R=1
10 F5 00 10                  watcher 0 region: $10 bytes at $F50010 (WRAM $0010)
36 F5 01 00                  watcher 0 region: $36 bytes at $F50100 (WRAM $0100)
FE F5 F0 00                  watcher 1 region: $FE bytes at $F5F000 (WRAM $F000)
```

Device: a response block `55 53 42 41 0F 00 …` (status `OK`); the session is open. From here the
device sends packed records only. Counter values `$2E` and `$2F` produce:

```
01 00 2E 00  <$10 bytes> <$36 bytes>     event: watcher 0, b=$2E, 0 skipped
01 00 2F 00  <$10 bytes> <$36 bytes>     event: watcher 0, b=$2F
01 01 2F 00  <$FE bytes>                 event: watcher 1, b=$2F ($2F & 7 == 7)
```

Between events the host can read or write on demand. A short (64-byte, `EXT`) `$16 WATCH_GET` of 2
bytes at `$F5001B`, zero-padded to 64 bytes:

```
55 53 42 41  16  01  20  01  02 F5 00 1B     WATCH_GET  space=SNES  flags=EXT  count=1  region
```

Device, possibly after more events: `03 00 00 00 <2 bytes>`. To close, a short `$18 WATCH_END`
(`55 53 42 41 18 01 20`, padded to 64); the device finishes any record in progress, sends
`02 00 00 00`, and is back to ordinary responses.
