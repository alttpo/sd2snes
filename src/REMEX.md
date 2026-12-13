# Remex (Retro Memory Extensions) protocol

Status: draft. Implemented in `remex.c` (protocol), `remexfs.c` (filesystem) and `cdcuser.c`
(stream transport). Tested on an FXPAK Pro (LPC1756), except section 15.

Remex is a framed request/response protocol for the FXPAK's USB serial port (CDC ACM). It replaces the
legacy 512/64-byte block framing for memory access and adds:

- pipelined requests whose responses come back in request order,
- stored *region sets* so repeated scattered reads and writes are one byte of addressing,
- *watchers* that read a region set whenever an SNES-side counter reaches a chosen value, and send
  the data unprompted on an out-of-band channel,
- control over SRAM auto-save,
- access to the SD card's files and folders: ranged reads and writes, folder listings, stat,
  rename and move, checksums, free space (section 10),
- the legacy protocol's console control and device information: reset the game, return to the
  menu, boot a ROM file, and read the firmware version, device name and running ROM (section 15).

Remex runs on the same CDC port as the legacy protocol. A session starts with an escape command sent in
legacy framing and ends with opcode `$00`, a CDC BREAK, or the port closing. The legacy protocol is
unchanged and remains the default.

## 1. Conventions

- All multi-byte integers are **little-endian**.
- `u24` addresses are FXPAK addresses, the same address space as the legacy protocol's SNES space
  (`space = 1`) `GET`/`PUT`: ROM at `$000000`, SRAM at `$E00000`, the WRAM shadow at `$F50000`, etc.
- A region is `addr u24` followed by `size u8`. A `size` of `0` means 256 bytes. A region must not
  extend past `$FFFFFF`.
- "Host" is the USB host (for example SNI). "Device" is the FXPAK firmware.

## 2. Session control

### 2.1 Reset (CDC BREAK)

A CDC `SEND_BREAK` request resets the whole USB interface, both legacy and Remex state, from any state.
It travels on the control endpoint, so a corrupt or misaligned data stream cannot block it.

| `SEND_BREAK` `wValue` | Device action |
|---|---|
| `$FFFF` (break on) | Reset everything (section 2.4). Abort any IN transfer in progress. Discard all OUT data until the break ends. |
| `$0000` (break off) | Stop discarding. The device is now idle in legacy mode with empty buffers. |
| any other value (timed break) | Reset everything immediately. No discard window. |

The device must advertise break support: the ACM functional descriptor's `bmCapabilities` becomes
`$06` (`SEND_BREAK` + line coding/control line state). Linux's `cdc-acm` driver refuses `tcsendbreak`
without the `$04` bit.

Dropping DTR (closing the port) resets everything too, as it does today.

### 2.2 Entering Remex

Host sequence:

1. Open the port and assert DTR.
2. `ResetOutputBuffer()`, then `Break(50 ms)`, then `ResetInputBuffer()`.
3. Send the **escape block** (below), in legacy framing.
4. Read and discard bytes until the hello frame (section 5, `$01`) with `seq = $FF` and the same
   nonce arrives. Time out after about 1 s.
5. Send Remex requests, starting with `seq = $00`.

The host must not send anything between the escape block and the hello frame.

Escape block, exactly 512 bytes:

| Offset | Size | Value |
|---|---|---|
| 0 | 4 | `'USBA'` |
| 4 | 1 | `$10` (legacy opcode `USBINT_SERVER_OPCODE_REMEX`) |
| 5 | 1 | `$00` (space, ignored) |
| 6 | 1 | `$00` (flags; must be 0) |
| 7 | 1 | `$01` (requested protocol version) |
| 8 | 4 | nonce `u32`, chosen at random by the host |
| 12 | 500 | `$00` |

The device does not send a legacy response to the escape block. Its reply is a Remex hello frame
(`op $01`, `seq $FF`) whose payload begins with the nonce.

Detecting firmware without Remex:

| Observation | Meaning |
|---|---|
| `Break()` fails with "not supported" (Linux) | Firmware predates Remex (no break capability bit). Skip Remex. |
| A legacy response block arrives: `'USBA'`, byte 4 = `$0F`, byte 5 ≠ 0 | Firmware rejected opcode `$10`. Use legacy. |
| Timeout | Treat as no Remex. Close and reopen the port (DTR reset) before using legacy. |

### 2.3 Leaving Remex

Request `$00`. The device sends its `$00` response as the final Remex frame, resets all Remex state, and
returns to legacy mode. The host must not send anything after the `$00` request until it has
received the `$00` response: bytes already in the device's receive buffer are discarded, but bytes
still held in the USB endpoint would be read as legacy commands.

### 2.4 What a reset clears

Every session end clears all of the following: `$00`, BREAK, DTR drop, USB bus reset or unplug,
device power cycle, and a stalled host (section 12).

- Remex receive and transmit buffers, parser state, and the expected request sequence number.
- The out-of-band sequence number.
- All region sets and all watchers.
- All file and folder handles (section 10.4). Open files are closed with `f_close`, so data the
  device has buffered for them is written to the card first. A USB unplug or power cycle cannot
  do this.
- The auto-save override (section 7). Auto-save returns to the config file's setting.
- Mode returns to legacy.

BREAK and DTR drop also reset all legacy state, completely: receive offset, command/data state,
block sizes, per-transfer counters, open file handles, and any IN transfer in progress.

## 3. Frames

Frames are written back to back on the bulk endpoints with no padding or alignment. USB packet
boundaries carry no meaning; both sides must treat the data as a byte stream. A frame is never
interleaved with another frame.

### 3.1 Request (host → device)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `op`. Bit 7 must be 0. |
| 1 | 1 | `seq` |
| 2 | 2 | `len u16`: number of payload bytes that follow |
| 4 | `len` | payload |

`seq` of the first request in a session is `$00`. Each following request uses the previous value
plus 1, modulo 256 (`$FF` is followed by `$00`).

### 3.2 Response (device → host)

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `op`. Bit 7 is the channel: 0 = on-demand, 1 = out-of-band. |
| 1 | 1 | `seq` |
| 2 | 1 | `status` (section 3.4) |
| 3 | 2 | `len u16`: number of payload bytes that follow |
| 5 | `len` | payload |

- **On-demand** frames answer requests: `op` is the request's `op` (with bit 7 cleared) and `seq` is
  the request's `seq`. Exactly one response is sent per request, in request order.
- **Out-of-band** frames are sent by the device unprompted. `seq` comes from the device's own counter:
  `$00` for the first out-of-band frame of a session, then +1 per frame, modulo 256. It never skips.

Hosts must skip `len` bytes for any `op` they do not recognize, and must ignore payload bytes beyond
the fields they know. Later protocol versions may append fields.

### 3.3 Request processing

The device checks each request in this order, and stops at the first failure:

1. **Sequence.** If `seq` ≠ expected, respond `BAD_SEQ` with payload `expected u8`, and do not
   execute the request. Whether or not it matched, the expected value becomes `seq + 1`.
2. **Opcode.** Bit 7 set, `$7F`, or an unassigned opcode: respond `BAD_OPCODE`.
3. **Length.** `len` does not match what the opcode requires: respond `BAD_LENGTH`.
4. **Arguments and state:** the codes in section 3.4.

In every failure case the device consumes the request's `len` payload bytes, so framing stays
intact. Unless a section says otherwise, an error response has an empty payload, and the request had
no effect.

### 3.4 Status codes

| Code | Name | Meaning |
|---|---|---|
| `$00` | `OK` | Success. |
| `$01` | `BAD_SEQ` | Sequence number was not the expected value. Payload: `expected u8`. |
| `$02` | `BAD_OPCODE` | Unknown, reserved, or channel bit set. |
| `$03` | `BAD_LENGTH` | `len` does not match the opcode's payload. |
| `$04` | `BAD_ARGUMENT` | A field is out of range (count 0, `k` not 1–8, `n` ≥ 2^k, a handle of the wrong kind, …). |
| `$05` | `BAD_ADDRESS` | A region extends past `$FFFFFF`. |
| `$06` | `ID_RANGE` | Set, watcher or handle ID ≥ the limit reported by hello or `$60`. |
| `$07` | `ID_IN_USE` | Defining a set, registering a watcher or opening a handle on an ID already in use. |
| `$08` | `ID_NOT_FOUND` | The set, watcher or handle ID is not defined or not open. |
| `$09` | `SET_IN_USE` | A watcher still refers to the region set. |
| `$0A` | `NO_RESOURCES` | The shared region pool is full, or every file (or folder) slot is in use. |
| `$0B` | `BUSY` | Temporarily not possible (for example MSU-1 streaming is active). Retry later. |
| `$0C` | `NOT_AVAILABLE` | Not possible in the current state (for example no game with SRAM loaded, no SD card, or a device without filesystem access). |
| `$0D` | `IO_ERROR` | SD card operation failed. Payload: `FRESULT u8` (section 10.2). |
| `$0E` | `BAD_PATH` | A path breaks the rules of section 10.3. |
| `$0F` | `DISK_FULL` | A write stopped early because the card is full. Payload: `written u16`. |

## 4. Opcode map

Opcodes are grouped by high nibble. In the read and write groups, a low nibble of 0 means "use a
stored region set" and 1–15 is the number of inline regions.

| Op | Name | Section |
|---|---|---|
| `$00` | exit Remex | 2.3 |
| `$01` | hello | 5 |
| `$02` | auto-save control | 7.1 |
| `$03` | sync SRAM now | 7.2 |
| `$04` | device information | 15.1 |
| `$05` | reset the SNES | 15.2 |
| `$06` | return to the menu | 15.3 |
| `$07` | boot a ROM file | 15.4 |
| `$10` | define region set | 6.1 |
| `$11` | free region set | 6.2 |
| `$12` | clear all region sets | 6.3 |
| `$20` | read region set | 6.4 |
| `$21`–`$2F` | read inline regions | 6.5 |
| `$30` | write region set | 6.6 |
| `$31`–`$3F` | write inline regions | 6.7 |
| `$40` | register watcher | 8.1 |
| `$41` | unregister watcher | 8.2 |
| `$42` | clear all watchers | 8.3 |
| `$50` | read CMD space | 9.1 |
| `$51` | write CMD space | 9.2 |
| `$60` | filesystem info | 10.6.1 |
| `$61` | free space | 10.6.2 |
| `$62` | stat | 10.6.3 |
| `$63` | make folder | 10.6.4 |
| `$64` | remove | 10.6.5 |
| `$65` | rename or move | 10.6.6 |
| `$66` | set file info | 10.6.7 |
| `$67` | close all handles | 10.7.1 |
| `$68` | open file | 10.7.2 |
| `$69` | close handle | 10.7.3 |
| `$6A` | read file | 10.7.4 |
| `$6B` | write file | 10.7.5 |
| `$6C` | truncate file | 10.7.6 |
| `$6D` | CRC-32 of a file range | 10.7.7 |
| `$6E` | open folder | 10.8.1 |
| `$6F` | read folder | 10.8.2 |
| `$7F` | reserved for extension | |
| `$C0` | watcher event (out-of-band) | 8.4 |

Every other value is unassigned and is answered with `BAD_OPCODE`.

## 5. `$01` hello

Request payload: `nonce u32` (`len` = 4).

Response payload (20 bytes):

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `nonce u32`, echoed |
| 4 | 1 | `version u8` = 1 |
| 5 | 1 | `max_sets u8`: region set IDs are `0` … `max_sets − 1` |
| 6 | 1 | `max_watchers u8`: watcher IDs are `0` … `max_watchers − 1` |
| 7 | 1 | `state u8`: bit 0 = auto-save currently enabled, bit 1 = auto-save override active |
| 8 | 2 | `region_pool u16`: total regions shared by all region sets |
| 10 | 4 | `fw_version u32` (`CONFIG_FWVER`) |
| 14 | 2 | reserved, 0 |
| 16 | 4 | `features u32`: optional opcode groups the device supports (below) |

`features` bits:

| Bit | Meaning |
|---|---|
| 0 | Filesystem opcodes `$60`–`$6F` (section 10). |
| 1 | `$04` device information (section 15.1). |
| 2 | `$05` reset the SNES (section 15.2). |
| 3 | `$06` return to the menu (section 15.3). |
| 4 | `$07` boot a ROM file (section 15.4). |
| 5–31 | Reserved, 0. |

Firmware that predates `features` sends a 16-byte payload. Hosts treat a missing field as 0, and do
not send the opcodes of a feature whose bit is clear (the device answers them with `BAD_OPCODE`, or
`NOT_AVAILABLE` if it knows the opcode but cannot serve it).

The hello frame sent after the escape block (section 2.2) has the same payload, with `seq = $FF`.

Planned limits for the first firmware: 32 region sets, 16 watchers, a pool of 256 regions. Hosts must
use the reported values, not these.

## 6. Region sets and memory access

A region set is an ordered list of 1–255 regions stored on the device under a host-chosen ID. Its
*total size* is the sum of its region sizes, at most 65280 bytes.

The host picks IDs, so it can pipeline a definition and its first use without waiting for a
response. Region sets do not change while defined; to change one, free it and define it again.
Requests take effect in order, so `$11` followed by `$10` on the same ID can be pipelined.

### 6.1 `$10` define region set

Request payload: `set u8`, `count u8`, then `count` × (`addr u24`, `size u8`). `len` = 2 + 4 × `count`.

Response payload: `total u16`, the set's total size.

Errors: `ID_RANGE`, `ID_IN_USE`, `BAD_ARGUMENT` (count 0), `BAD_ADDRESS`, `NO_RESOURCES`.

### 6.2 `$11` free region set

Request payload: `set u8`. Errors: `ID_RANGE`, `ID_NOT_FOUND`, `SET_IN_USE`.

### 6.3 `$12` clear all region sets

No payload. If any watcher refers to any set, respond `SET_IN_USE` and free nothing. Otherwise free
every set.

### 6.4 `$20` read region set

Request payload: `set u8`.

Response payload: the bytes of every region, concatenated in set order (`len` = the set's total size).

Errors: `ID_RANGE`, `ID_NOT_FOUND`.

### 6.5 `$21`–`$2F` read inline regions

`count` = `op & $0F`. Request payload: `count` × (`addr u24`, `size u8`). `len` = 4 × `count`.

Response payload: the region bytes concatenated in request order.

Errors: `BAD_ADDRESS`.

### 6.6 `$30` write region set

Request payload: `set u8`, then exactly the set's total size of data, in set order.
`len` = 1 + total size. The device validates the ID and length before writing anything.

Errors: `ID_RANGE`, `ID_NOT_FOUND`, `BAD_LENGTH`.

### 6.7 `$31`–`$3F` write inline regions

`count` = `op & $0F`. Request payload: `count` × (`addr u24`, `size u8`, `data[size]`).
`len` must equal 4 × `count` plus the sum of the sizes.

Regions are written in order as they arrive. If the request turns out to be malformed
(`BAD_LENGTH`, `BAD_ADDRESS`), regions before the bad one **may already have been written**.

### 6.8 Notes on memory access

- Reads and writes go through the FPGA, like legacy SNES-space `GET`/`PUT`. They are not atomic with
  respect to the running SNES.
- `$F50000`–`$F6FFFF` is the FXPAK's shadow copy of WRAM. The FPGA fills it by snooping CPU writes,
  so DMA writes to WRAM do not appear there. Writing to it changes only the shadow copy, not the
  SNES's WRAM.
- The CMD space (`$2A00`–`$2DFF`) is not part of this address space. Use `$50` and `$51` (section 9).

## 7. SRAM saving

### 7.1 `$02` auto-save control

Request payload: `mode u8`: `0` = disable, `1` = enable, `2` = clear the override (follow the config
file). Response payload: `state u8`, the same as hello's `state` field.

The override:

- replaces the config file's `enable_autosave` for the game loop's CRC-based auto-save and the
  MSU-1 loop's auto-save (MSU-1 games additionally need the config's `enable_autosave_msu1`);
- does not affect the save the firmware makes when the SNES is reset or returns to the menu;
- is held in RAM only and never written to the config file;
- is cleared when the session ends (section 2.4).

Errors: `BAD_ARGUMENT` (mode > 2).

### 7.2 `$03` sync SRAM now

No payload. Writes the game's SRAM to its `.srm` file on the SD card. The response is sent after the
write finishes. On success, the device updates its auto-save baseline so the same contents are not
saved again.

Errors:

- `NOT_AVAILABLE`: no game is running, or the game has no SRAM.
- `BUSY`: MSU-1 audio or data streaming is active.
- `IO_ERROR` with payload `FRESULT u8`.

This blocks the firmware for the length of the SD write, typically about 100 ms. Watchers are not
evaluated during that time.

## 8. Watchers

A watcher reads one byte `b` from `b_addr`. When `b` reaches a chosen value modulo 2^k, the device
reads a region set and sends it on the out-of-band channel.

Intended use: SNES-side code (for example in the NMI exec hook) increments a frame counter, and
`b_addr` points at its low byte. Watchers then deliver data once every 2^k frames, at a chosen phase
`n`, or with `k = 0` on every frame.

### 8.1 `$40` register watcher

Request payload (`len` = 7):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `wid u8`: watcher ID |
| 1 | 3 | `b_addr u24` |
| 4 | 1 | `k u8`, 0–8 |
| 5 | 1 | `n u8`, must be < 2^k (so 0 when `k = 0`) |
| 6 | 1 | `set u8`: region set to read |

Errors: `ID_RANGE` (wid or set), `ID_IN_USE` (wid), `ID_NOT_FOUND` (set), `BAD_ARGUMENT` (k, n).

On success the device reads `b` once and stores it, without firing. A watcher registered partway
through a matching frame therefore waits for the next one.

### 8.2 `$41` unregister watcher

Request payload: `wid u8`. Errors: `ID_RANGE`, `ID_NOT_FOUND`.

### 8.3 `$42` clear all watchers

No payload. Always `OK`.

### 8.4 Evaluation

The device repeats the following while idle. It runs in the game loop, the MSU-1 loop, and the menu
loop. The menu loop sleeps 20 ms per pass, so watchers are much coarser there.

For each watcher, in ascending `wid` order:

1. Read `b`. Watchers with the same `b_addr` share one read of `b` in a pass. The device reads `b`
   again only if at least 16 ms (about one frame) have passed since that read, which happens when
   events earlier in the pass took that long; only then could `b` have moved by more than one frame.
   So an event's set may be read up to 16 ms after its `b` was, possibly in the next frame: hosts
   that need a set and `b` from the same frame should put `b` in the set.
2. If `b` equals the value stored for the watcher, nothing happens.
3. Otherwise:
   - Taking `b` as a counter that goes up by 1 per frame, count the values strictly between the
     stored value and `b`, counting upward modulo 256, that satisfy `(v & ((1 << k) − 1)) == n` (for
     `k = 0`, all of them). These are matching frames the device did not get to evaluate; each counts
     as a **skip**.
   - Store `b`.
   - If `(b & ((1 << k) − 1)) == n` (always, for `k = 0`), the watcher **fires**.

With a counter that increments once per frame, a watcher fires once per matching frame, or once
per frame for `k = 0`, and every matching frame is either delivered or counted in `skipped`. A
frame the device is too busy to evaluate (SD writes, MSU-1 streaming, large responses, other
watchers' events) is counted as a skip when `b` is next read, as long as fewer than 256 frames have
passed. If `b` is not such a counter (it jumps, or goes backwards), the watcher still fires on every
change to a matching value, but the skip counts mean nothing.

When a watcher fires:

- If at least half of the device's transmit buffer (1 KiB) is free, the device reads the region set
  and sends a watcher event.
- Otherwise the host is behind: the fire is skipped too, and counts as one more skip.

The skip count stops at 255.

### 8.5 `$C0` watcher event (out-of-band)

Response frame with `op = $C0`, an out-of-band `seq`, and `status = OK`.

Payload:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `wid u8` |
| 1 | 1 | `b u8`: the value that triggered the read |
| 2 | 1 | `skipped u8`: matching frames skipped since this watcher's previous event (section 8.4), at most 255 |
| 3 | total size | region set data, in set order |

`skipped` resets to 0 after each event.

Timing: the reads start as soon as the device sees the matching `b`, normally well under a
millisecond after the SNES writes it. Large sets take longer to read than a scanline, so SNES-side
code should keep the watched data stable for a while after updating the counter.

## 9. CMD space

The CMD space is the FPGA's 1 KiB command RAM (`snescmd` in the firmware and FPGA). It holds the
firmware's SNES-side hooks and the mailboxes between the SNES and the MCU, and the NMI exec hook,
which runs host-supplied code on the SNES CPU.

The SNES sees it at `$2A00`–`$2DFF` in banks `$00`–`$3F` and `$80`–`$BF`, but only while the FPGA
unlocks it: while the menu runs, while the CPU is inside one of the hooks, or when `$2BB2` grants
access (section 9.3). At any other time those addresses are open bus to the game.

The CMD space is not part of the `u24` address space of sections 6 and 8, and region sets cannot
refer to it. Addresses in this section are the SNES addresses `$2A00`–`$2DFF`.

### 9.1 `$50` read CMD space

Request payload: `addr u16`, `size u16` (`len` = 4).

Response payload: `size` bytes from `addr` up.

Errors: `BAD_ARGUMENT` (size 0), `BAD_ADDRESS` (`addr` < `$2A00` or `addr + size` > `$2E00`).

### 9.2 `$51` write CMD space

Request payload: `addr u16`, then the data. `len` = 2 + data size, at least 3.

The device checks the address range before writing anything. It writes the bytes in ascending
address order, with one exception: if the range includes `$2C00`, the byte for `$2C00` is written
last, after all the others. If the session ends partway through the request, earlier bytes may have
been written, but `$2C00` has not.

Errors: `BAD_LENGTH` (`len` < 3), `BAD_ADDRESS` (`addr` < `$2A00` or `addr + len − 2` > `$2E00`).

Writes have the FPGA side effects of section 9.3: `$2C00` arms or disarms the exec hook, and
`$2BB2` loads the map unlock register.

### 9.3 Layout

| Address | Size | Name | Contents |
|---|---|---|---|
| `$2A00` | 1 | `MCU_CMD` | Command from the SNES to the MCU. The menu issues its commands here. In a game, the in-game hook copies the command for a pressed button combination here (`$80` reset, `$81` reset to menu, `$82`/`$83` cheats on/off, `$84` kill the NMI hook, `$85` hooks off for 10 s, `$40`/`$41` save/load state). **Writing a command here issues it.** |
| `$2A01` | 1 | | Command parameter (ROM slot for combo carts). |
| `$2A02` | 1 | `SNES_CMD` | MCU's reply to the menu (`$55` ready, `$AA` error). |
| `$2A04` | 12 | `MCU_PARAM` | Command parameters: RTC time, file and directory addresses, skin and cheat sources. |
| `$2A10`–`$2AFF` | 240 | in-game hook | Copied from the menu ROM when a game starts (`snescmd_prepare_nmihook`). The NMI/IRQ hook entry `$2A10` (reads the pads, runs WRAM cheats, enters the savestate handler), the return vector at `$2A6C`, and the reset hook at `$2A7D`. |
| `$2AD8`–`$2B9F` | 6 per cheat | WRAM cheats | Up to 32 `lda #v` / `sta $bbaaaa` pairs, ended by `rts`, called once per NMI. Overlaps the end of the hook image. Rewritten from the cheat list when a game starts. |
| `$2AF9`–`$2AFE` | 6 | warm boot | Warm reset signature, its complement and the saved stack pointer (menu and SPC player). |
| `$2BB0` | 1 | `COMBO_VERSION` | Combo cart support version. |
| `$2BB2` | 1 | `MAP` | Map unlock register. Bits 0/1: SNES write/read access to the CMD space. Bits 2/3: write/read access to FXPAK memory in banks `$E0`–`$EF`. Bits 4/5: the same for `$F0`–`$FF`. The FPGA also loads this register when the MCU (or the host, with `$51`) writes this byte. |
| `$2BF0` | 2 | `NMI_PAD` | Pad state read by the in-game hook. |
| `$2BF2` | 1 | `NMI_CMD` | Command the FPGA mapped from that pad state. |
| `$2BFA`–`$2BFF` | 6 | hook flags | `$4200` mirror, pad latch, buttons enable, vector disable, WRAM-cheat disable, WRAM-cheat count. |
| `$2C00`–`$2DFF` | 512 | `EXE` | NMI exec hook (section 9.4). |

Only `$2C00` and `$2BB2` have side effects in the FPGA. Everything else is plain RAM that the
firmware and the hooks read. Writing the hook areas while a game runs changes code that the SNES
executes every frame. The menu also runs from this RAM, and it uses `MCU_CMD`, `SNES_CMD` and
`MCU_PARAM` for every menu operation, so do not write the CMD space while the menu is running.

### 9.4 NMI exec hook

While `$2C00` is non-zero, the FPGA answers the CPU's next native-mode NMI vector fetch (`$00FFEA`)
with `$2C00`, so the CPU runs the code at `$2C00` instead of the game's NMI handler. While that code
runs, the FPGA unlocks the CMD space and gives the SNES read and write access to all FXPAK memory in
banks `$C0`–`$FF`. For example, `$F50000`–`$F6FFFF` is the WRAM shadow, `$E00000` is SRAM, and
other addresses are free PSRAM.

The code must end with `jmp ($FFEA)` (`6C EA FF`). The FPGA detects that read of `$FFEA`, locks
the memory map again, and the CPU continues into the in-game hook if it is enabled, or the game's
NMI handler. The code must preserve the CPU state the game's handler expects. The code runs on
every NMI until `$2C00` is set to `$00`.

The hook only runs when the FPGA's NMI hooks are active:

- not during the first 10 seconds after a SNES reset, if `enable_hook_holdoff` is set in the
  config (the default);
- not for 10 seconds after command `$85`;
- only for NMI in native mode. An IRQ, or an NMI in emulation mode, does not trigger it;
- only if the game uses NMI. The FPGA picks NMI or IRQ for its hooks by watching which vectors the
  game fetches.

To replace a routine safely:

1. If a routine may be running, write `$2C00 = $00`, then wait until at least one NMI has passed
   (more than 17 ms, or until a watcher on a frame counter has moved).
2. Write the new routine in a single `$51` request starting at `$2C00`. The device writes `$2C00`
   last (section 9.2), so the hook is armed only after the rest of the routine is in place.

A routine written in one request with step 1 skipped can be overwritten while the CPU is executing
it.

## 10. Filesystem

Opcodes `$60`–`$6F` give access to the files and folders on the FXPAK's SD card (FAT12, FAT16 or
FAT32, through FatFs). They are available when hello's `features` bit 0 is set (section 5).

The design:

- Paths are absolute, UTF-8 on the wire, and checked against one set of rules (section 10.3), so a
  host sees the same behaviour from the FXPAK and from an emulated device.
- Files and folders are accessed through handles whose IDs the host chooses, like region set and
  watcher IDs, so an open, its reads and its close can be pipelined without waiting.
- Reads and writes carry their own file offset. There is no seek and no hidden file position, so
  requests can be pipelined and repeated safely.
- Errors from FatFs come back as `IO_ERROR` with the `FRESULT` code (section 10.2).

Using these opcodes does not end the session: region sets and watchers stay in place throughout.

### 10.1 Common rules

- **Lengths.** A request's `len` must equal the sum of its fields, with each path counted as
  2 + `path_len` bytes. Otherwise the response is `BAD_LENGTH`.
- **No card.** If no SD card is mounted, every opcode other than `$60`, `$67` and `$69` responds
  `NOT_AVAILABLE`. A device that does not offer filesystem access (hello `features` bit 0 clear)
  may answer all of them with `NOT_AVAILABLE` or `BAD_OPCODE`.
- **MSU-1.** While MSU-1 audio or data streaming is active, every opcode other than `$60`, `$67`
  and `$69` responds `BUSY`, so that SD access cannot starve the MSU-1 buffers. `$60` reports this
  state.
- **Order of checks.** After the checks of section 3.3, the device answers `NOT_AVAILABLE` or
  `BUSY` as above, then checks the IDs, the paths and the other arguments, in that order, before it
  touches the card. Unless an opcode says otherwise, a request that fails had no effect.
- **Blocking.** The device does not evaluate watchers or serve other requests while a filesystem
  request runs. Frames missed this way are counted as skips when the watchers next run (section
  8.4).

### 10.2 `FRESULT` codes

`IO_ERROR` carries one of these values. The numbers are fixed by this specification, whatever FatFs
version the firmware uses, and an emulated device maps its host's errors onto them.

| Value | Name | Typical cause |
|---|---|---|
| 1 | `FR_DISK_ERR` | The card failed a read or write. |
| 2 | `FR_INT_ERR` | Internal error, for example a damaged FAT. |
| 3 | `FR_NOT_READY` | The card does not respond. |
| 4 | `FR_NO_FILE` | The file (last path component) does not exist. |
| 5 | `FR_NO_PATH` | A folder in the path does not exist, or is a file. |
| 6 | `FR_INVALID_NAME` | The device's FAT layer rejected the name. |
| 7 | `FR_DENIED` | Not allowed: the file is read-only, the folder is not empty, a file was opened as a folder or the reverse, or the folder or card is full. |
| 8 | `FR_EXIST` | The destination already exists. |
| 9 | `FR_INVALID_OBJECT` | The handle's file or folder became invalid (for example the card was replaced). |
| 10 | `FR_WRITE_PROTECTED` | The card is write-protected. |
| 13 | `FR_NO_FILESYSTEM` | The card has no FAT volume. |
| 16 | `FR_LOCKED` | The file is open elsewhere (section 10.9). |
| 18 | `FR_TOO_MANY_OPEN_FILES` | The FAT layer's lock table is full. |

Hosts treat any other value as a generic I/O error.

### 10.3 Paths

A path is sent as `path_len u16` followed by `path_len` bytes of UTF-8, without a terminator.

- It is absolute: it starts with `/`, and `/` separates its components. `/` alone is the root
  folder. A trailing `/` is not allowed. The device never uses or changes a current folder.
- Each component is 1–255 characters long. It must not be `.` or `..`, and must not end with a
  space or a dot (FAT drops those silently, so two different names would mean the same file).
- These characters are not allowed: U+0000–U+001F, U+007F, and `"` `*` `:` `<` `>` `?` `\` `|`.
- Every character must be one that code page 1252 can represent: the firmware's FAT layer stores
  names in that code page. This covers ASCII, Latin-1 (U+00A0–U+00FF), and the CP1252 characters
  at `$80`–`$9F` (such as `€`, `‘`, `’`, `“`, `”`, `…`, `–`, `—`, `™`).
- The whole path, after conversion to CP1252 (one byte per character), is at most `max_path`
  bytes (`$60`, section 10.6.1).
- Invalid UTF-8 (overlong forms, surrogates, truncated sequences) is not allowed.

A path that breaks any of these rules gets `BAD_PATH`. The root `/` is accepted by `$62`, `$6E` and
as the parent of other paths, and gets `BAD_PATH` from `$63`, `$64`, `$65`, `$66` and `$68`.

Names match case-insensitively, as on FAT: `/ROMS/Zelda.SFC` and `/roms/zelda.sfc` are the same
file. New files and folders keep the case the host gave.

Names in responses are UTF-8 too.

### 10.4 Handles

A handle refers to an open file or an open folder. Handle IDs are `0` … `max_handles − 1`, one ID
space shared by files and folders. At most `max_files` files and `max_dirs` folders can be open at
once (all three limits come from `$60`).

- Opening on an ID already in use: `ID_IN_USE`. On an ID ≥ `max_handles`: `ID_RANGE`.
- Opening a file while `max_files` files are open, or a folder while `max_dirs` folders are open:
  `NO_RESOURCES`.
- Using an ID that is not open: `ID_NOT_FOUND`. Using a folder handle where a file handle is
  needed, or the reverse: `BAD_ARGUMENT`.
- Handles last until `$69`, `$67`, or the end of the session (section 2.4).

Because handles are opened in request order, a host can pipeline open, reads or writes, and close on
a fresh ID without waiting for responses. If the open fails, the requests that use the handle fail
with `ID_NOT_FOUND`. A host must pipeline this way only on an ID that is free by then (never opened,
or closed by an earlier request): if the open fails with `ID_IN_USE`, the requests after it act on
the handle that was already open.

### 10.5 Entry record

`$62` and `$6F` describe a file or folder with this record:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `size u32`: file size in bytes; 0 for a folder |
| 4 | 2 | `fdate u16`: FAT date of the last modification |
| 6 | 2 | `ftime u16`: FAT time of the last modification |
| 8 | 1 | `attr u8`: FAT attributes |
| 9 | 1 | `flags u8`: bit 0 = `name` is the 8.3 short name (below); other bits 0 |
| 10 | 2 | `name_len u16` |
| 12 | `name_len` | `name`, UTF-8 |

`fdate`: bits 15–9 year − 1980, bits 8–5 month (1–12), bits 4–0 day (1–31). `ftime`: bits 15–11
hour, bits 10–5 minute, bits 4–0 seconds / 2. Both are local time, as the FXPAK's clock keeps it,
with no time zone. A value of 0 means unknown.

`attr`: `$01` read-only, `$02` hidden, `$04` system, `$10` folder, `$20` archive. Other bits are 0.

`name` is the long name. If the long name has characters that CP1252 cannot represent (the card was
written by a computer), the device sends the 8.3 short name instead (for example `SONGNA~1.PCM`) and
sets `flags` bit 0. The short name is a valid path component for every other opcode.

The longest record is 12 + 765 bytes (255 characters of up to 3 UTF-8 bytes each).

### 10.6 Path operations

#### 10.6.1 `$60` filesystem info

No payload. Never `BUSY`, and `NOT_AVAILABLE` only from a device without filesystem access.

Response payload (12 bytes):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `max_handles u8`: handle IDs are `0` … `max_handles − 1` |
| 1 | 1 | `max_files u8`: files open at once |
| 2 | 1 | `max_dirs u8`: folders open at once |
| 3 | 1 | `state u8`: bit 0 = card mounted, bit 1 = MSU-1 streaming active (opcodes answer `BUSY`) |
| 4 | 2 | `max_path u16`: longest path, in CP1252 bytes (section 10.3) |
| 6 | 2 | `max_io u16`: most bytes per `$6A` read or `$6B` write |
| 8 | 4 | `max_crc u32`: most bytes per `$6D` request |

Hosts must use the reported values. Planned values for the first firmware: 8 handles, 2 files,
2 folders, `max_path` 255, `max_io` 4096, `max_crc` 65536.

#### 10.6.2 `$61` free space

No payload. Response payload (12 bytes): `cluster_bytes u32`, `total_clusters u32`,
`free_clusters u32`.

The first `$61` after the card is mounted can take several seconds: the device counts the free
clusters by reading the whole FAT. Later ones are fast. Hosts should allow for this in their
timeouts.

#### 10.6.3 `$62` stat

Request payload: path. Response payload: the entry record (section 10.5) of the file or folder.
`name` is the name as stored on the card, which may differ in case from the request. For `/`, the
record has `attr = $10`, `size`, `fdate` and `ftime` 0, and an empty name.

Errors: `BAD_PATH`, `IO_ERROR` (`FR_NO_FILE`, `FR_NO_PATH`, …).

#### 10.6.4 `$63` make folder

Request payload: `flags u8`, then the path.

| `flags` bit | Meaning |
|---|---|
| 0 | Succeed if the folder already exists. Without it, an existing folder gives `IO_ERROR` `FR_EXIST`. |
| 1 | Create missing parent folders too. Without it, a missing parent gives `IO_ERROR` `FR_NO_PATH`. |
| 2–7 | Must be 0 (`BAD_ARGUMENT`). |

An existing file at the path gives `IO_ERROR` `FR_EXIST` in all cases. With bit 1, parents are
created one at a time from the root down; if one fails, the folders created before it remain.

#### 10.6.5 `$64` remove

Request payload: the path. Removes a file, or a folder that is empty. The device never removes
folders recursively: a host removes the contents first.

Errors: `BAD_PATH`, `IO_ERROR` (`FR_NO_FILE`, `FR_DENIED` for a non-empty folder or a read-only
entry, `FR_LOCKED` for an open file or a folder open on a handle).

#### 10.6.6 `$65` rename or move

Request payload: `flags u8`, the source path, then the destination path.

Renames a file or folder, or moves it to another folder (the destination's parent must exist). Only
the folder entry changes; file data is not copied.

| `flags` bit | Meaning |
|---|---|
| 0 | Replace: if the destination is an existing file, remove it first. |
| 1–7 | Must be 0 (`BAD_ARGUMENT`). |

- Without bit 0, an existing destination gives `IO_ERROR` `FR_EXIST`. An existing folder is never
  replaced (`FR_EXIST`), and a read-only file is not either (`FR_DENIED`).
- Replacing is not atomic: the device removes the destination, then renames. If the rename fails,
  the destination is already gone.
- A destination that names the same entry with different case changes only the case of its name.
- Moving a folder into itself or one of its own subfolders gives `BAD_PATH`.
- An open file, or a folder open on a handle, cannot be renamed, moved or replaced (`IO_ERROR`
  `FR_LOCKED`).

#### 10.6.7 `$66` set file info

Request payload (`len` = 9 + `path_len`):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `flags u8`: bit 0 = set `fdate`/`ftime`, bit 1 = set attributes; other bits must be 0 |
| 1 | 2 | `fdate u16` |
| 3 | 2 | `ftime u16` |
| 5 | 1 | `attr u8`: new values of the attribute bits selected by `attr_mask` |
| 6 | 1 | `attr_mask u8`: which attributes to change; only `$01`, `$02`, `$04` and `$20` may be set |
| 7 | 2+ | path |

The device stores `fdate` and `ftime` as given; the host is responsible for valid values.

Errors: `BAD_ARGUMENT` (flags, or other bits in `attr_mask`), `BAD_PATH`, `IO_ERROR`.

### 10.7 Files

#### 10.7.1 `$67` close all handles

No payload. Closes every open file and folder, as `$69` would, and always responds `OK`, even if a
flush fails. Never `BUSY`.

#### 10.7.2 `$68` open file

Request payload: `fid u8`, `mode u8`, then the path. Response payload: `size u32`, the file's size
after opening.

| `mode` bits | Meaning |
|---|---|
| 0 | Read access (`$6A`, `$6D`). |
| 1 | Write access (`$6B`, `$6C`). |
| 3–2 | What to do about an existing or missing file: `0` = open an existing file (`FR_NO_FILE` if missing); `1` = create a new file (`FR_EXIST` if it exists); `2` = create the file, or truncate it to 0 bytes if it exists; `3` = open the file, or create it if missing. |
| 7–4 | Must be 0. |

`mode` must have bit 0 or bit 1 set, and values 1–3 of bits 3–2 need bit 1. Otherwise
`BAD_ARGUMENT`.

Errors: `ID_RANGE`, `ID_IN_USE`, `NO_RESOURCES`, `BAD_ARGUMENT`, `BAD_PATH`, `IO_ERROR`
(`FR_NO_FILE`, `FR_NO_PATH`, `FR_EXIST`, `FR_DENIED` for a folder or a read-only file opened for
writing, `FR_LOCKED`, …).

#### 10.7.3 `$69` close handle

Request payload: `id u8`. Closes a file or folder handle. For a file opened for writing, data
the device still holds is written to the card first, and the file's modification time is set.

The ID is freed even when the flush fails; the response is then `IO_ERROR`, and the end of the
file's data may not have been written.

Errors: `ID_RANGE`, `ID_NOT_FOUND`, `IO_ERROR`.

#### 10.7.4 `$6A` read file

Request payload (`len` = 7): `fid u8`, `offset u32`, `count u16`.

Response payload: the file's bytes from `offset`, at most `count` of them. Fewer are sent when the
file ends first, and none when `offset` is at or past the end.

If the card fails after the device has started sending the data, it cannot report `IO_ERROR` any
more: it ends the session (section 2.4) rather than send wrong data. The same applies to `$6F`.

Errors: `ID_RANGE`, `ID_NOT_FOUND`, `BAD_ARGUMENT` (not a file, not opened for reading, `count` 0
or > `max_io`), `IO_ERROR`.

#### 10.7.5 `$6B` write file

Request payload: `fid u8`, `flags u8`, `offset u32`, then the data. `len` = 6 + data size, and the
data size must be 1 … `max_io` (`BAD_LENGTH` otherwise).

`flags` bit 0: after writing, flush the file to the card (as `$69` does, but keep it open). Other
bits must be 0.

Writes the data at `offset`, extending the file if the data goes past its end. `offset` must be at
most the current file size: a write cannot leave a gap (`BAD_ARGUMENT`), since on FAT the gap
would hold whatever data the card held there before. `offset` + data size must not exceed
`$FFFFFFFF` (`BAD_ARGUMENT`).

The device checks the handle, its mode and `offset` before writing anything. After that, the data is
written as it arrives:

- If the card fills up, the response is `DISK_FULL` with `written u16`, the number of bytes
  written. The file has grown by those bytes.
- After an `IO_ERROR`, some of the data may have been written.

Errors: `ID_RANGE`, `ID_NOT_FOUND`, `BAD_LENGTH`, `BAD_ARGUMENT` (not a file, not opened for
writing, flags, offset), `DISK_FULL`, `IO_ERROR`.

Writes are fastest when `offset` and the data size are multiples of 512.

#### 10.7.6 `$6C` truncate file

Request payload (`len` = 5): `fid u8`, `size u32`. Shortens the file to `size` bytes, which must be
at most its current size (`BAD_ARGUMENT`); the file cannot be extended this way.

Errors: `ID_RANGE`, `ID_NOT_FOUND`, `BAD_ARGUMENT` (not a file, not opened for writing, size),
`IO_ERROR`.

#### 10.7.7 `$6D` CRC-32 of a file range

Request payload (`len` = 13): `fid u8`, `offset u32`, `length u32`, `crc_in u32`.

Response payload: `crc u32`, the CRC-32 of the file's bytes `offset` … `offset + length − 1`,
continued from `crc_in`.

The CRC is the common CRC-32 (zlib, PNG, Ethernet: polynomial `$04C11DB7`, reflected, initial value
and final XOR `$FFFFFFFF`), with the same continuation as zlib's `crc32(crc_in, data, length)`:
`crc_in` = 0 starts a new CRC, and feeding a result back in as `crc_in` for the next range gives the
CRC of both ranges together. So a host checks a whole file in pieces of up to `max_crc` bytes
without reading it over USB. With `length` = 0 the response is `crc_in`.

Errors: `ID_RANGE`, `ID_NOT_FOUND`, `BAD_ARGUMENT` (not a file, not opened for reading, `length` >
`max_crc`, or the range extends past the end of the file), `IO_ERROR`.

### 10.8 Folders

#### 10.8.1 `$6E` open folder

Request payload: `did u8`, then the path of a folder (`/` for the root).

Errors: `ID_RANGE`, `ID_IN_USE`, `NO_RESOURCES`, `BAD_PATH`, `IO_ERROR` (`FR_NO_PATH`, also for a
path that names a file).

#### 10.8.2 `$6F` read folder

Request payload (`len` = 3): `did u8`, `max_bytes u16`. `max_bytes` must be at least 778, room for
the longest record (`BAD_ARGUMENT` otherwise).

Response payload: `count u8`, then `count` entry records (section 10.5), at most `max_bytes` bytes
in total. The device sends as many of the folder's next entries as fit, up to 255. `count` = 0 means
the folder has no more entries; the handle stays open until it is closed.

- Entries come in the order they are stored on the card, not sorted.
- `.`, `..` and the volume label are never included. Hidden and system entries are included, with
  their attributes.
- If the folder changes while the handle is open, added or removed entries may or may not be
  listed.

Errors: `ID_RANGE`, `ID_NOT_FOUND`, `BAD_ARGUMENT` (not a folder, `max_bytes`), `IO_ERROR`.

### 10.9 Interaction with the running firmware

- **Locking.** A file may be open for reading by any number of handles, or for writing by one, and
  not both. This includes files the firmware itself has open, such as a running MSU-1 game's
  `.msu` and `.pcm` files. Opening a file against these rules, and removing, renaming or replacing
  an open file, gives `IO_ERROR` `FR_LOCKED`; so does removing or renaming a folder that a handle
  has open.
- **The running game.** The game runs from the FXPAK's memory: changing or removing its ROM file
  does not affect it until it is loaded again. Its `.srm` file is not kept open, so it can be
  written, but the firmware's next SRAM save (auto-save, reset or return to the menu) overwrites
  it. To change a running game's save, write SRAM through memory writes (`$E00000`) and `$03`.
- **The menu** may show a folder's old contents until it reads the folder again.
- **Interrupted sessions.** If the session ends (section 2.4), open files are closed and keep what
  was written to them. A host that must not leave a partial file behind writes to a temporary name,
  closes it, checks it with `$6D`, and then moves it over the real name with `$65` and the replace
  flag.

### 10.10 Host notes

- To transfer a file, open it, pipeline `$6A` or `$6B` requests of `max_io` bytes, and close it.
  Keeping a few requests in flight is enough to keep USB busy.
- Requests that touch the card can take a long time: `$61` the first time, and `$69` or `$6B` while
  the card is busy writing. The device does not count this against the stall timeout (section 12),
  and hosts should allow several seconds before they give up on a response.

## 11. Ordering guarantees

1. On-demand responses arrive in request order, one per request.
2. Frames never interleave.
3. No event for watcher `w` arrives before the response to the `$40` that registered it.
4. No event for `w` arrives after the response to the `$41`, `$42` or `$00` that removed it.
5. The out-of-band `seq` increases by exactly 1 per out-of-band frame. A gap means lost data; the
   host should reset the session.

## 12. Flow control and host requirements

- The host may pipeline any number of requests. When the device's receive buffer is full, it stops
  accepting USB OUT packets (NAK), and host writes block until there is room.
- The device may block while sending if the host is not reading. **The host must read
  continuously**, from a reader that does not depend on its writes completing, or the two sides
  can deadlock.
- **Stall timeout.** If the host stops reading while the device has data to send, or stops sending
  in the middle of a request, for 1 second, the device ends the session (as for BREAK). While the
  device waits, the game loop is blocked: SRAM auto-save and the SNES reset button wait too.
- The device handles up to 8 requests per pass of its main loop, evaluating watchers between
  requests. While a game is running, at most one of them is a filesystem request (`$61`–`$6F`),
  so that SD card access does not hold up the game loop.
- The device sends a partly filled USB packet as soon as it has nothing more to send. It does not
  wait to fill 64 bytes.
- On a protocol error the host cannot recover from (for example an out-of-band `seq` gap or an
  unexpected `op`), the host should BREAK and enter Remex again.

## 13. Firmware requirements

These address bugs in the legacy implementation and apply to the Remex implementation:

1. **The USB interrupt only moves bytes.** It copies OUT packets into a receive ring buffer and
   feeds the IN endpoint from a transmit ring buffer. All parsing, FPGA/SPI access and SD access
   happen in main-loop context. Today, `CDC_BulkIn` calls `usbint_handler_dat`, which does SPI and
   SD reads, from the interrupt.
2. **Never drop received data.** A packet that cannot be accepted yet is left unread in the OUT
   endpoint, which NAKs the host until it is read (`USB_OutPending`/`USB_OutArm` in both `usbhw.c`).
   This also applies to the legacy protocol while its server is busy: previously `CDC_BulkOut`
   ignored such packets, and on the STM32 they were lost because the packet had already been taken
   from the FIFO and the endpoint re-armed.
3. **One reset routine.** All USB state lives in one place, and one routine resets it, called for
   BREAK, DTR drop, `$00` and bus reset. Today, a disconnect leaves `recv_buffer_offset`, the
   per-transfer counters and the open file handle stale.
4. **Bounded work per pass.** The main loop handles at most one request and one watcher evaluation
   pass per iteration, so requests, watchers, MSU-1 refills and auto-save all make progress.

## 14. Emulated devices

An emulator may offer a Remex device to hosts on a TCP connection instead of a serial port. The byte
stream on the connection is exactly the serial port's, and serial port events map as follows:

| Serial port | TCP |
|---|---|
| Open the port, assert DTR | Connect |
| Close the port, drop DTR: reset everything (section 2.4) | Close the connection |
| `SEND_BREAK`: reset everything | Close the connection and connect again |

The emulator listens on the loopback interface only. One connection at a time acts as the open port.
Further connections wait, unread, until it closes, and the oldest then becomes the open port; a
waiting connection that closes is dropped with no effect, so a host may probe the port by connecting
and closing without disturbing a session. Port 24940 is the conventional default.

Hosts enter Remex as in section 2.2, with the reconnect standing in for `Break()`. An emulator need
not implement legacy commands other than the escape block.

### 14.1 Filesystem on an emulated device

An emulated device serves the filesystem opcodes (section 10) from a virtual SD card: one folder on
the host computer, kept for this purpose (ROMs, MSU-1 files). That folder is the root `/`. The
emulator keeps it in its own per-user storage and creates it on first use; it may let its user
choose another folder instead. If the folder cannot be used, the device clears hello `features`
bit 0 and answers `$60`–`$6F` with `NOT_AVAILABLE`. It never falls back to another folder, such as
the current folder or the ROM's.

The card has a capacity, which the emulator's user can set (snes9x: 32 GiB by default). The device
counts the space the card's files use as FAT would: every regular file in the folder, rounded up to
whole clusters of 32 KiB (folders count nothing; links and other special files, as below, are not
followed or counted). Then:

- `$61` reports `total_clusters` as the capacity in clusters, and `free_clusters` as the capacity
  less the used clusters, or 0 if the files use more; never more than the host volume has free.
- A `$6B` write that would need more clusters than are free stops at the capacity: the response is
  `DISK_FULL` with the bytes written, as on a full card.
- A capacity below what the folder already holds leaves the card with no free space. Nothing is
  deleted.
- Files can be added to or removed from the folder on the host while the device runs; they count
  from the device's next `$61`, open for writing, or refused write at the latest.

The device must not give access to anything outside that folder:

- Every path is checked against section 10.3 before it is used. This already excludes `..`,
  drive letters, `\` and alternate data streams (`:`).
- Paths are resolved one component at a time from the root folder. Symbolic links, Windows
  junctions and other reparse points, and anything that is neither a regular file nor a folder
  (devices, FIFOs, sockets), are treated as if they did not exist: they are left out of folder
  listings, and a path through them gives `FR_NO_FILE` or `FR_NO_PATH`. The root folder itself is
  resolved once, when the device starts, and may be a link.
- `/` cannot be removed, renamed or replaced (`BAD_PATH`, section 10.3).

So that hosts see FAT behaviour, the device also:

- matches names case-insensitively, also on a case-sensitive host filesystem, and keeps the case
  given for new names;
- limits files to `$FFFFFFFF` bytes;
- reports modification times as FAT local date and time (2-second resolution), and attributes
  from the host's (folder, read-only, and hidden on Windows);
- applies the locking rules of section 10.9 among its own handles;
- reports free space as above, in clusters of 32 KiB, limited to `$FFFFFFFF` clusters;
- maps host errors to the `FRESULT` codes of section 10.2.

Differences from the FXPAK, which hosts may see:

- Names that cannot be represented under the rules of section 10.3 have no 8.3 short name to fall
  back on: they are left out of folder listings, and `flags` bit 0 of an entry record is never set.
- Windows device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, in any case and
  with any extension) give `BAD_PATH` on every host platform. The FXPAK allows them.
- The host may refuse operations that FAT allows, such as writing to a file another program holds
  open; these give `FR_DENIED` or `FR_LOCKED`.
- MSU-1 is not emulated, so the opcodes never answer `BUSY`.

### 14.2 Console control on an emulated device

An emulator has no menu. It offers section 15 as follows:

- `$04`: `fw_version` is the one hello reports; `fpga_features` and `config` are 0. `state` bit 0
  is set while a ROM is loaded. The version string is the emulator's version, and the device name
  names the emulator. The ROM path is the loaded ROM's path inside the folder of section 14.1, or
  just its file name, without a leading `/`, when it lies outside that folder; with no ROM loaded
  it is empty.
- `$05` resets the emulated SNES (a soft reset, as the emulator's own reset command). With no ROM
  loaded it answers `NOT_AVAILABLE`.
- `$06` is not offered: hello `features` bit 3 is clear, and the device answers `NOT_AVAILABLE`.
- `$07` loads the file from the folder of section 14.1 as opening it in the emulator does, saving
  the current game's SRAM first. When the filesystem is off, `features` bit 4 is clear and the
  device answers `NOT_AVAILABLE`. If the emulator cannot load the file after the checks pass, it is
  left with no ROM loaded, and the response is `IO_ERROR` `FR_INT_ERR`.
- The emulator answers `$05` and `$07` after it has acted. If its user interface is busy (a modal
  dialog) and does not take the request within 5 s, the answer is `BUSY` and nothing happens.

## 15. Console control and device information

These opcodes do what the legacy commands `INFO`, `RESET`, `MENU_RESET` and `BOOT` do, without
leaving the session: region sets, watchers and open handles stay in place throughout, and keep
working in the menu and in the new game. Each is offered when its hello `features` bit is set
(section 5).

The device acts on `$05`, `$06` and `$07` before it handles the requests that follow them, so a
request pipelined after one of them sees the console after the reset or the boot. Watchers keep
running: their counter bytes and region sets refer to FXPAK memory, which now belongs to the menu
or the new game.

### 15.1 `$04` device information

No payload. Response payload:

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `fw_version u32` (`CONFIG_FWVER`, as in hello) |
| 4 | 2 | `fpga_features u16`: the FPGA feature enable bits in use (legacy `INFO` bytes 6–7) |
| 6 | 2 | `config u16`: bit 0 = in-game hook enabled, bit 1 = in-game savestates enabled (legacy `INFO` bytes 10–11) |
| 8 | 1 | `state u8`: bit 0 = a game is running (clear while the menu runs), bit 1 = the game uses MSU-1 |
| 9 | 1 | reserved, 0 |
| 10 | 1 | `version_len u8` |
| 11 | `version_len` | firmware version string, ASCII, for example `1.11.2` |
| | 1 | `name_len u8` |
| | `name_len` | device name, ASCII, for example `FXPAK PRO STM32` or `sd2snes Mk.III` |
| | 2 | `rom_len u16` |
| | `rom_len` | path of the ROM file the device loaded last, UTF-8 (section 10.3 describes paths). While the menu runs, this is the menu's own file (`/sd2snes/m3nu.bin` on an FXPAK Pro). |

Errors: none besides `BAD_LENGTH`.

### 15.2 `$05` reset the SNES

No payload. Resets the SNES, as the reset button does: the running game (or the menu) starts again
from its reset vector. The game's memory and SRAM stay as they are.

The response is sent before the reset happens.

Errors: none besides `BAD_LENGTH`.

### 15.3 `$06` return to the menu

No payload. Ends the running game as a long press of the reset button does: the device saves the
game's SRAM to its `.srm` file (if it has SRAM), then loads and starts the menu. While the menu runs
already, this does nothing.

The response is sent before the device returns to the menu. The requests that follow are handled
once the menu runs, about 1 s later.

Errors: none besides `BAD_LENGTH`.

### 15.4 `$07` boot a ROM file

Request payload: `flags u8`, then `path` (section 10.3). `flags` must be 0; it is reserved for
options such as the legacy command's hold in reset.

Loads the ROM file at `path` and starts it, as choosing it in the menu does: the device loads its
SRAM from the `.srm` file, its cheats, and its MSU-1 files, adds it to the menu's recent games, and
releases the SNES from reset into it. If a game is running, the device saves that game's SRAM first.

From an MSU-1 game, the device first returns to the menu (as `$06` does), and loads the new ROM from
there. This takes about 1 s longer.

The response is sent once the new game is running, or the load has failed. Loading takes up to a
few seconds for a large ROM; hosts should allow 10 s.

Errors, in this order:

- `BAD_LENGTH`.
- `NOT_AVAILABLE`: no SD card, or a device without filesystem access.
- `BAD_PATH`: the path breaks the rules of section 10.3, or is `/`.
- `BAD_ARGUMENT`: `flags` is not 0.
- `IO_ERROR` with `FRESULT u8`: there is no such file or folder (`FR_NO_FILE`, `FR_NO_PATH`).
- `BAD_ARGUMENT`: the path names a folder, or a file whose name has no extension (the device
  derives the `.srm` and `.msu` names from it).
- `IO_ERROR` with `FRESULT u8`: the file cannot be opened for reading, for example `FR_LOCKED` while
  a handle has it open for writing (section 10.9).
- `BAD_ARGUMENT`: the file is empty.

Up to here, the request has no effect, and the running game or the menu continues. If the load
fails after the device has started it (`IO_ERROR`; for example a Game Boy ROM without the Super Game
Boy files the firmware needs), the device returns to the menu: the SNES is reset, and the game that
ran before does not continue.

## 16. Example

All bytes in hex. The session has just been entered.

Define set 0 with two regions, `$F50010` (2 bytes) and `$E00000` (256 bytes):

    → 10 00 0A 00  00 02  10 00 F5 02  00 00 E0 00
    ← 10 00 00 02 00  02 01                          total = 258

Read set 0:

    → 20 01 01 00  00
    ← 20 01 00 02 01  <258 data bytes>

Register watcher 0 on `b_addr = $E00100`, `k = 2`, `n = 1`, using set 0 (fires when `b & 3 == 1`),
while the counter is 3:

    → 40 02 07 00  00  00 01 E0  02  01  00
    ← 40 02 00 00 00

The counter reaches 5. The first out-of-band event:

    ← C0 00 00 05 01  00 05 00  <258 data bytes>    len = 3 + 258 = 261
