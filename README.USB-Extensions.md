# USB protocol extensions

Status: **draft for review**. Based on firmware v1.12.0. Implemented on branch `usb-ext` and tested on
an FXPAK Pro (Mk.III); the STM32 build compiles but is untested.

Additions to the `USBA` command protocol (`src/usbinterface.c`):

- **Filesystem opcodes** `$10 CRC`, `$11 STAT`, `$12 TRUNCATE`, `$13 SETINFO`, and the `EXT` flag
  (`$20`) on file-space `GET`, `PUT` and `MV`: ranged reads and writes, move to another folder with
  optional replace.
- **SRAM control** `$14 SRAM`: auto-save override and save on request.
- **Watch sessions** `$15 WATCH`, `$16 WATCH_GET`, `$17 WATCH_PUT`, `$18 WATCH_END`: the device sends
  chosen memory regions unprompted each time a watched byte (typically a frame counter the SNES
  increments) changes to a chosen value modulo 2^`k`, and serves many-region reads and writes with
  64-byte commands and unpadded replies.
- **Recovery**: closing the port, a USB reset or a BREAK resets all command state (section 11.1).

Existing opcodes behave as before. Hosts detect support with `INFO` and the `EXT` flag (section 4).

**Shared with sd2snes+.** `$10 CRC` and `EXT` on file-space `GET`/`PUT` are sd2snes+'s `CRC` opcode
and `FILEOFF` flag, with the same command and response layouts, so hosts of either firmware work with
both. This firmware adds an optional length to `$10 CRC` (bytes 252–255, which sd2snes+ does not read)
and has no key mode.

## 1. Motivations

- **Frame-synchronous reads.**
  - Polling with `GET`/`VGET` on a timer lands several reads in one frame or none, each a round trip.
  - A watch reads once per frame when the game says the frame is done, and sends without being asked.
- **Many scattered regions.** `VGET`/`VPUT` carry at most 8 regions of 255 bytes; `$16 WATCH_GET` and
  `$17 WATCH_PUT` carry up to 126 regions of 256 bytes.
- **File details.**
  - `$11 STAT` gives one file's or folder's size, modification date and time, and attributes,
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
  - Opcodes `$10 CRC` to `$18 WATCH_END`, the `EXT` branches, the `INFO`+`EXT` reply, and the watch
    session (watcher state, evaluation, records)
  - Records go out from the main loop through `send_buffer` and `CDC_block_send`, like responses
  - The data phases of `$15 WATCH`, `$17 WATCH_PUT` and `PUT`+`EXT` go to `usbext.c`
  - `GET`+`EXT` reuses the `GET` data path from an offset
- **`src/usbinterface.c`**:
  - New opcodes and the `EXT` flag in the opcode list
  - A call into `usbext.c` at the top of `usbint_handler_cmd`:
    - It takes opcodes `$10 CRC` and up, file-space `GET`/`PUT`/`MV` with `EXT`, and every command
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

## 4. Detection and limits (`INFO` + `EXT`)

A plain `INFO` is unchanged. `INFO` with the `EXT` flag gets a different response block instead: a
marker, then **records** that say what the firmware supports. Upstream firmware and sd2snes+ ignore
`EXT` on `INFO` and send a plain `INFO`. A plain `INFO` has the current file name at byte 16, which
starts with `/` or is empty, so it never holds the marker.

To detect support, send `INFO` with flags `$20` (`EXT`) and any `space`. If bytes 16–23 are the ASCII
marker `USBA-EXT`, read the records. Otherwise the reply is a plain `INFO`, and the firmware has none
of the extensions and no records.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `'USBA'` |
| 4 | 1 | `$0F` (response) |
| 5 | 1 | status: `OK` |
| 6 | 10 | reserved, 0 |
| 16 | 8 | marker: ASCII `USBA-EXT` |
| 24 | 228 | record area 1 |
| 252 | 4 | size: 0 (no data blocks) |
| 256 | 4 | firmware version magic, as in a plain `INFO` |
| 260 | 64 | firmware version string, as in a plain `INFO` |
| 324 | 64 | device name, as in a plain `INFO` |
| 388 | 124 | record area 2 |

Like any other opcode, `INFO` is rejected during a watch session (section 5.7). A session ends when
the port closes, so a host that detects support right after opening the port is never in one.

### 4.1 Records

Each record is a `tag u8`, a `len u8` (payload bytes, 0–255), then the payload. Firmware fills area 1
first and continues in area 2. A host reads them the same way:

- Start at the beginning of area 1.
- Tag `$00` ends the area; the rest of it is 0. Continue with area 2, then stop.
- A record never crosses the end of its area. If the `len` byte or the payload would run past it,
  ignore that record and the rest of the area.
- Skip records with tags you do not know, by `len`.
- Read a payload as its tag's entry below says. One that entry calls unusable counts as absent.
- Do not depend on record order. A tag appears at most once.

| Tag | Record |
|---|---|
| `$00` | end of area |
| `$01` | `ext_caps`: capability bits (below) |
| `$02` | `ext_version`: 1 |
| `$03` | `max_watchers`: watchers per session (16) |
| `$04` | `max_regions`: regions per session, all watchers together (256) |
| `$05`–`$FE` | free: given out in this table, one per value that a feature or firmware fork asks for |
| `$FF` | reserved |

Values in parentheses are this firmware's; hosts must use the reported ones.

Tags `$01`–`$04` each hold one unsigned big-endian integer, `len` bytes wide (1–8): read the whole
payload as the value. Firmware may send a value wider than it needs. A record with `len` 0 or over 8
is unusable: treat it as absent.

Each value has its own tag so that a firmware can report the parts of this document it implements and
nothing else. A fork that has only `$10 CRC`, say, sends `$01` with bit 0 set and no other record.
A fork that wants to report something of its own (counters, limits of its own commands) asks for a tag,
which is added to this table with a pointer to the fork's description of the payload. Hosts read only
the tags they know, so records from forks never disturb others.

This firmware sends, from byte 24: `01 08` and `ext_caps` as 8 bytes, `02 01 01`, `03 01 10`,
`04 02 01 00`.

`ext_caps` is big-endian, like every integer record: this firmware sends 8 bytes, and bit `i` has
the value 2^`i`, so bits 0–7 are in the last byte. Bits 0–4 are features sd2snes+ also has
(its `NB_CAP3_*` names in parentheses); the rest are this document's.

| `ext_caps` bit | Feature |
|---|---|
| 0 | `$10 CRC`: paths, resume (section 6.1) |
| 1 | `$10 CRC`: `length` at 252 (section 6.1) |
| 2 | `$10 CRC`: mode 1, sd2snes+'s key mode (`FILEKEY`; its `src/filecrc.h`) |
| 3 | `EXT` on file-space `GET` and `PUT`: `offset` at 248 (`FILEOFF`; section 6.2) |
| 4 | `GET` + `EXT`: a non-zero `length` is a maximum (`FILELEN`; section 6.2) |
| 5 | `MV` + `EXT` (section 6.2) |
| 6 | `$11 STAT` (section 6.1) |
| 7 | `$11 STAT` + `EXT`: volume size and free space (section 6.1) |
| 8 | `$12 TRUNCATE` (section 6.1) |
| 9 | `$13 SETINFO` (section 6.1) |
| 10 | `$14 SRAM` (section 8) |
| 11 | Watch sessions, `$15 WATCH` to `$18 WATCH_END` (section 5); needs `$03` and `$04` |
| 12 | BREAK resets command state (section 11.1) |
| 13–63 | reserved, 0 |

This firmware sets bits 0, 1 and 3–12 (`$1FFB`).

Check the bit before using a feature: older firmware ignores `EXT` (a ranged `GET` silently reads from
the start of the file).

## 5. Watches and watch sessions

A **watcher** watches one byte, `b`, at `b_addr` in the space `b_space`. It keeps the value of `b` it
last saw, its **stored value**. A value `v` **matches** the watcher when `v` mod 2^`k` = `n`: the low
`k` bits of `v` equal `n`. When `b` changes to a matching value, the watcher **fires**: the device
reads the watcher's regions and sends them as an **event**.

Intended use: SNES code increments a counter once per frame after the frame's work, and `b_addr`
points at its low byte. The watcher then fires every 2^`k` frames, on the frames where `b` mod
2^`k` = `n`. A game's own frame counter often works.

With `k` = 0 every value matches (`v` mod 1 is always 0, and `n` must be 0): the watcher fires on
every change of `b`, which for a frame counter is every frame.

A session starts with `$15 WATCH` and ends with `$18 WATCH_END`. While it is open the device sends only
**records** (section 5.4) and accepts only `$16 WATCH_GET`, `$17 WATCH_PUT` and `$18 WATCH_END`.

### 5.1 Evaluation

The stored value is first set when the session opens: right after the `$15 WATCH` response, the
device reads each watcher's `b` and stores it, without firing. From then on, the device evaluates
the watchers, in index order, whenever its main loop services USB (in the menu, game, MSU-1 and system
information loops). For each watcher:

1. Read `b`. Watchers with the same `b_space` and `b_addr` share one read per pass, unless 16 ms or
   more have passed since that read (events earlier in the pass took that long).
2. If `b` equals the stored value, the watcher is done for this pass.
3. Count a **skip** for each matching value that `b` passed through unseen: the values after the stored
   value and before `b`, counting up and wrapping from `$FF` to `$00` (from `$FE` to `$02`, these are
   `$FF`, `$00` and `$01`). This assumes `b` counts up by 1.
4. Store `b`.
5. If `b` matches, fire. If the host is behind (the IN endpoint still holds data handed to it 2 ms
   or more earlier), send nothing and count a skip instead.

Each watcher keeps a skip count. Its next event reports the count (`skipped`, section 5.4), which then
restarts at 0. The count does not wrap: it stays at 255 once it gets there.

A watcher reads its regions as soon as it fires, with no wait. The SNES keeps running meanwhile, so
an event is not a snapshot:

- The device fills one 512-byte buffer and starts the next only once USB has taken the previous one so
  it is never more than about 1 ms ahead of the wire. The spread between an event's first and last
  regions is therefore about its size divided by the throughput: about 16 ms for 9 KiB at 540 KB/s.
- A watcher that shares its read of `b` (step 1) can fire on a value read earlier in the pass, while
  events before it were sent: at most 16 ms earlier.

To check that region data comes from the frame of `b`, include `b_addr` among the regions next to that
data (with `r_space` = `b_space`). If the copy in the event differs from `b`, the frame moved on during
the read.

With a counter that counts up by 1 once per frame, every matching frame is either delivered or counted
as skipped, as long as fewer than 256 frames pass between evaluations (SD writes, SRAM saves and other
operations delay them). With any other `b`, the watcher still fires on every change to a matching
value, but its skip counts mean nothing.

**Bandwidth.** Events, `$16 WATCH_GET` and `$17 WATCH_PUT` share the device's USB throughput, about
9 KiB per 60 Hz frame (about 540 KB/s on an FXPAK Pro). Beyond that, events are skipped and counted.
No budget is enforced; hosts combining several clients' watches should keep each frame's total below it.

### 5.2 `$15` WATCH

`space` = 1 (SNES); other values are reserved. Each watcher names its own spaces. Flags: `64BDATA`
sets the size of this command's data blocks; `EXT` makes the session's records packed instead of
padded (section 5.4). `NORESP` must not be set.

| Offset | Size | Field |
|---|---|---|
| 7 | 1 | `W u8`: watchers, 0 to `max_watchers` |
| 8 | 2 | `N u16`: total regions, 0 to `max_regions` |
| 10 | 8 × `W` | watcher entries |
| 10 + 8`W` | 4 × `N` | region entries (section 9): watcher 0's `R`, then watcher 1's, and so on |

| Watcher entry offset | Size | Field |
|---|---|---|
| 0 | 1 | `b_space u8`: the space of `b_addr`, 1 (SNES) or 3 (CMD) |
| 1 | 3 | `b_addr u24` |
| 4 | 1 | `k u8`: 0–8 |
| 5 | 1 | `n u8`: below 2^`k` (so 0 when `k` = 0) |
| 6 | 1 | `r_space u8`: the space of this watcher's regions, 1 (SNES) or 3 (CMD) |
| 7 | 1 | `R u8`: this watcher's region count; the `R`s sum to `N` |

`b_addr` and the region addresses are 24-bit addresses within their space, as `GET` and `PUT` take
them in that space:

- SNES space (1): the FXPAK's memory map, not the SNES CPU's. ROM starts at `$000000`, SRAM at
  `$E00000`, and WRAM is `$F50000`–`$F6FFFF` (WRAM `$7E0010` is `$F50010`). Every 24-bit address is valid.
- CMD space (3): the FXPAK's command buffer, which the SNES also reads and writes, at the addresses
  the SNES uses for it. For example, the SNES clears `$2C00` after running code placed in the buffer.
  `b_addr` must be below `$10000`, and a region must not extend past `$FFFF`.

A watcher may fire on a byte in one space and read regions in the other. Watcher `i`'s ID is `i`. A
watcher may have no regions. `W` = 0 opens a session for `$16 WATCH_GET` and `$17 WATCH_PUT` only.

The command is one stream of 10 + 8`W` + 4`N` bytes: the command block, then data blocks (size per
`64BDATA`, last one padded) if longer. Entries may span blocks. The host always sends the blocks `W`
and `N` call for, even if out of range. The device validates after receiving everything and sends a
response block with size 0; `OK` means the session is open.

Errors (no session): `BAD_ARGUMENT` (`space`, `W`, `N`, the `R` sum, `b_space`, `r_space`, a CMD-space
`b_addr` of `$10000` or more, `k`, `n`, a region past the end of its space).

### 5.3 Short commands

With `EXT`, `$16 WATCH_GET`, `$17 WATCH_PUT` and `$18 WATCH_END` use **64-byte command blocks**, as
`VGET`/`VPUT` do. Fields keep their offsets and end at byte 63, so a short command carries at most
14 regions. Both sizes may be mixed in a session.

`EXT` on these opcodes sets only the command's size. Whether a session's records are packed is set
once, by `EXT` on its `$15 WATCH` (section 5.4).

### 5.4 Records

During a session the device sends records. `EXT` on the session's `$15 WATCH` sets their layout:

- `EXT` set: **packed** (recommended). Records follow each other with no padding.
- `EXT` clear: **padded**. Each record starts on a `B`-byte boundary and is zero-padded to a multiple
  of `B`: `B` = 64 if the `$15 WATCH` had `64BDATA`, else 512.

Each record begins with a 4-byte header:

| Tag | Record | Bytes 1–3 | Then |
|---|---|---|---|
| `$01` | event | `wid`, `b`, `skipped` | the watcher's region data |
| `$02` | end (reply to `$18 WATCH_END`) | 0, 0, 0 | nothing |
| `$03` | reply to `$16 WATCH_GET` | status, 0, 0 | with `OK`, the region data |
| `$04` | reply to `$17 WATCH_PUT` | status, 0, 0 | nothing |
| `$05` | rejected | opcode received, `$83 REJECTED`, 0 | nothing |

In an event, `wid` is the watcher's ID, `b` the value that fired it, and `skipped` its skips since its
previous event (section 5.1). The host knows each record's length from its own commands. No tag is
`'U'` (`$55`), so records are distinguishable from response blocks.

Packed records are faster: a short final packet completes the host's read at once, where a padded
record ends on a full packet plus a zero-length packet. Median round trip of a 16-byte `$16 WATCH_GET`
in a running game:

| Command block | Padded (`B` = 64) | Packed |
|---|---|---|
| 512 bytes | 0.84 ms | 0.75 ms |
| 64 bytes (`EXT`, section 5.3) | 0.27 ms | 0.25 ms |

Ordering: the `$15 WATCH` response precedes all records; records never interleave; replies (`$02`–`$05`)
come in command order; no event follows the `$02` end record.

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

#### `$10` CRC

The sizes and CRC-32s of up to 16 files, so a host can tell which files the card already has, or
verify an upload, without reading them back. This is sd2snes+'s `CRC` opcode (its `src/filecrc.h`).

| Command offset | Size | Field |
|---|---|---|
| 8 | 4 | `resume_offset u32`: where the first path starts; 0 = its beginning |
| 12 | 4 | `resume_crc u32`: the CRC register at `resume_offset`; read only when `resume_offset` is not 0 |
| 16 | 1 | mode: 0. sd2snes+'s key mode (1) is not supported here; this firmware does not read the byte |
| 252 | 4 | `length u32`: bytes of the first path to hash from `resume_offset`; 0 = to its end (`ext_caps` bit 1) |
| 256 | 256 | paths, absolute, each NUL-terminated; an empty one, one the block cuts, or the 16th ends the list |

| Response offset | Size | Field |
|---|---|---|
| 5 | 1 | status: always `OK` here; on sd2snes+, 2 = not now (only its menu serves `CRC`) |
| 6 | 1 | `done u8`: paths finished, counting from the first |
| 7 | 1 | `partial u8`: 1 = the next path was started and not finished |
| 8 | 4 | with `partial`: its `resume_offset` |
| 12 | 4 | with `partial`: its `resume_crc` |
| 16 + 12`i` | 12 | path `i`'s entry, for `i` < `done` |

| Entry offset | Size | Field |
|---|---|---|
| 0 | 1 | 0 = hashed; 1 = not opened (missing, a folder, a relative path); 2 = a read failed, or `resume_offset` is past the end |
| 1 | 3 | 0 (sd2snes+'s key mode sets byte 1) |
| 4 | 4 | `size u32`: the file's size |
| 8 | 4 | `crc u32`: zlib's `crc32()` of the bytes hashed |

A command reads for about 100 ms. Whatever is left is the host's next command:

- If `partial` is 0, send the paths after the first `done` again.
- If `partial` is 1, send them starting with the unfinished path, with the returned `resume_offset`
  and `resume_crc`. When a `length` was given, reduce it by the bytes already hashed.

The device keeps nothing between commands. The register is zlib's before the final inversion: to hash
a range that starts mid-file without a prefix, send `resume_crc` = `$FFFFFFFF`; to continue from a
prefix whose CRC the host knows, send that CRC XOR `$FFFFFFFF`. A `length` past the end of the file
stops at the end; `size` tells the host where that is. On sd2snes+, `length` is not read and the whole
rest of the file is hashed: send a non-zero `length` only with `ext_caps` bit 1.

#### `$11` STAT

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
| 248 | 4 | `offset u32` |
| 252 | 4 | `length u32`; 0 = to end of file |

The response size is min(`length`, file size − `offset`), sent as for `GET`; none on error or size 0.
This is sd2snes+'s `FILEOFF` (`NB_CAP3_FILEOFF`, with `NB_CAP3_FILELEN` for `length`).

Errors: `FR_INVALID_PARAMETER` (`offset` > file size), `FR_NO_FILE` (also a folder), other `FRESULT`s;
`BAD_ARGUMENT` (path not NUL-terminated).

#### `PUT` + `EXT`: write part of a file

| Command offset | Size | Field |
|---|---|---|
| 248 | 4 | `offset u32`, at most the current size (0 for a new file) |
| 252 | 4 | `size u32`: data bytes that follow |

Opens without truncating (creates if missing) and writes at `offset`, extending the file as needed.
No gaps are allowed, since FAT would fill them with stale card contents. As for `PUT`, the response
precedes the data phase and the host always sends the data; after an error it is discarded. SD errors
during the data phase (full card) cannot be reported: the device stops writing. Verify with
`$11 STAT` and `$10 CRC`. This is sd2snes+'s `FILEOFF` on `PUT`.

Errors: `FR_INVALID_PARAMETER` (`offset` > size), `FR_DENIED` (read-only or a folder), other
`FRESULT`s; `BAD_ARGUMENT` (path not NUL-terminated).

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

`EXT` is flag `$20`, previously unused upstream; on file-space `GET` and `PUT` it is sd2snes+'s
`FILEOFF`. Without it every opcode behaves as before.

| Opcode | Effect of `EXT` |
|---|---|
| `INFO` | a marker and records (the extensions' capabilities and limits) instead of a plain `INFO` (section 4) |
| `GET` (file space) | read from `offset` (section 6.2) |
| `PUT` (file space) | write at `offset` without truncating (section 6.2) |
| `MV` (file space) | destination is a full path; optional replace (section 6.2) |
| `$11 STAT` | adds volume size and free space (section 6.1) |
| `$15 WATCH` | packed records for the session (section 5.4) |
| `$16 WATCH_GET`, `$17 WATCH_PUT`, `$18 WATCH_END` | 64-byte command block (section 5.3) |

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
  - Addresses are those of `GET`/`PUT` in the region's space (section 5.2): SNES (`space` = 1; must
    not extend past `$FFFFFF`) or CMD (`space` = 3; must not extend past `$FFFF`).
  - The space is the command's `space` for `$16 WATCH_GET` and `$17 WATCH_PUT`, and the watcher's
    `r_space` for `$15 WATCH`.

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

1. `INFO` + `EXT`: check the marker, find record `$01`, and check its `ext_caps` bits 0, 3, 5 and 6. End any open watch session with `$18 WATCH_END`.
2. `PUT` (no `EXT`) the whole file to `/roms/.game.sfc.tmp`.
3. If interrupted: `$11 STAT` the temporary file for its size `s`, then `PUT`+`EXT` from `offset` = `s`.
4. `$10 CRC` the temporary file, repeating with the resume fields while `partial` is set; compare
   with the host's CRC.
5. Optionally `$13 SETINFO` to copy the host file's modification time.
6. `MV`+`EXT` with bit 0 set, from `/roms/.game.sfc.tmp` to `/roms/game.sfc`.
7. Reopen a watch session if needed.

## 11. Effect on the running firmware

- All new opcodes run in the main loop, as existing ones do. While one runs:
  - The game loop does not service the reset button, auto-save or MSU-1 buffering
  - Watches skip frames (counted)
- Long operations: the first `$11 STAT`+`EXT` after mount (FatFs counts free clusters; can take
  seconds), `$10 CRC` (about 100 ms of card reads), `$14 SRAM` mode 3 (an SRAM save, about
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

With `ext_caps` bit 12, a **BREAK** (CDC `SEND_BREAK`; `tcsendbreak()`, `TIOCSBRK`/`TIOCCBRK`,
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

Host opens the session (`$15 WATCH`, flags `$A0` = `EXT` | `64BDATA`); 38 bytes, zero-padded to one
512-byte command block:

```
55 53 42 41  15  01  A0      'USBA'  WATCH  space=SNES  flags=EXT|64BDATA
02  00 03                    W=2 watchers, N=3 regions
01 E0 70 0E  00 00  01 02    watcher 0: b at SNES $E0700E  k=0 n=0 (every change)        regions SNES, R=2
01 E0 70 0E  03 07  01 01    watcher 1: b at SNES $E0700E  k=3 n=7 (b mod 8 = 7)         regions SNES, R=1
10 F5 00 10                  watcher 0 region: $10 bytes at $F50010 (WRAM $0010)
36 F5 01 00                  watcher 0 region: $36 bytes at $F50100 (WRAM $0100)
FE F5 F0 00                  watcher 1 region: $FE bytes at $F5F000 (WRAM $F000)
```

Device: a response block `55 53 42 41 0F 00 …` (status `OK`); the session is open. From here the
device sends packed records only. Counter values `$2E` and `$2F` produce:

```
01 00 2E 00  <$10 bytes> <$36 bytes>     event: watcher 0, b=$2E, 0 skipped
01 00 2F 00  <$10 bytes> <$36 bytes>     event: watcher 0, b=$2F
01 01 2F 00  <$FE bytes>                 event: watcher 1, b=$2F ($2F mod 8 = 7)
```

Between events the host can read or write on demand. A short (64-byte, `EXT`) `$16 WATCH_GET` of 2
bytes at `$F5001B`, zero-padded to 64 bytes:

```
55 53 42 41  16  01  20  01  02 F5 00 1B     WATCH_GET  space=SNES  flags=EXT  count=1  region
```

Device, possibly after more events: `03 00 00 00 <2 bytes>`. To close, a short `$18 WATCH_END`
(`55 53 42 41 18 01 20`, padded to 64); the device finishes any record in progress, sends
`02 00 00 00`, and is back to ordinary responses.
