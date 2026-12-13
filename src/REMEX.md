# Remex (Retro Memory Extensions) protocol

Status: draft. Implemented in `remex.c` (protocol) and `cdcuser.c` (stream transport); not yet
tested on hardware.

Remex is a framed request/response protocol for the FXPAK's USB serial port (CDC ACM). It replaces the
legacy 512/64-byte block framing for memory access and adds:

- pipelined requests whose responses come back in request order,
- stored *region sets* so repeated scattered reads and writes are one byte of addressing,
- *watchers* that read a region set whenever an SNES-side counter reaches a chosen value, and send
  the data unprompted on an out-of-band channel,
- control over SRAM auto-save.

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
device power cycle, and a stalled host (section 11).

- Remex receive and transmit buffers, parser state, and the expected request sequence number.
- The out-of-band sequence number.
- All region sets and all watchers.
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
| `$04` | `BAD_ARGUMENT` | A field is out of range (count 0, `k` not 1–8, `n` ≥ 2^k, …). |
| `$05` | `BAD_ADDRESS` | A region extends past `$FFFFFF`. |
| `$06` | `ID_RANGE` | Set or watcher ID ≥ the limit reported by hello. |
| `$07` | `ID_IN_USE` | Defining a set or registering a watcher on an ID already in use. |
| `$08` | `ID_NOT_FOUND` | The set or watcher ID is not defined. |
| `$09` | `SET_IN_USE` | A watcher still refers to the region set. |
| `$0A` | `NO_RESOURCES` | The shared region pool is full. |
| `$0B` | `BUSY` | Temporarily not possible (for example MSU-1 streaming is active). Retry later. |
| `$0C` | `NOT_AVAILABLE` | Not possible in the current state (for example no game with SRAM loaded). |
| `$0D` | `IO_ERROR` | SD card operation failed. Payload: FatFs `FRESULT u8`. |

## 4. Opcode map

Opcodes are grouped by high nibble. In the read and write groups, a low nibble of 0 means "use a
stored region set" and 1–15 is the number of inline regions.

| Op | Name | Section |
|---|---|---|
| `$00` | exit Remex | 2.3 |
| `$01` | hello | 5 |
| `$02` | auto-save control | 7.1 |
| `$03` | sync SRAM now | 7.2 |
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
| `$7F` | reserved for extension | |
| `$C0` | watcher event (out-of-band) | 8.4 |

Every other value is unassigned and is answered with `BAD_OPCODE`.

## 5. `$01` hello

Request payload: `nonce u32` (`len` = 4).

Response payload (16 bytes):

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

On success the device reads `b` once and records whether the condition currently holds (for `k = 0`,
the value of `b`), without firing. A watcher registered partway through a matching frame therefore
waits for the next one.

### 8.2 `$41` unregister watcher

Request payload: `wid u8`. Errors: `ID_RANGE`, `ID_NOT_FOUND`.

### 8.3 `$42` clear all watchers

No payload. Always `OK`.

### 8.4 Evaluation

The device repeats the following while idle. It runs in the game loop, the MSU-1 loop, and the menu
loop. The menu loop sleeps 20 ms per pass, so watchers are much coarser there.

1. For each distinct `b_addr` among registered watchers, read one byte.
2. For each watcher in ascending `wid` order:
   - With `k = 0`: if `b` differs from the value stored for the watcher, the watcher **fires**.
     Store `b`.
   - Otherwise `match = (b & ((1 << k) − 1)) == n`. If `match` and the watcher's previous result was
     false, the watcher **fires**. Store `match` as the previous result.

The trigger is edge-based: a watcher fires once per stretch of consecutive matching evaluations
(`k ≥ 1`) or once per change of `b` (`k = 0`). With a counter that increments once per frame, that
is once per matching frame, or once per frame for `k = 0`.

When a watcher fires:

- If at least half of the device's transmit buffer (1 KiB) is free, the device reads the region set
  and sends a watcher event.
- Otherwise the host is behind: the fire is **skipped**, and the watcher's skip count goes up by 1
  (it stops at 255).

A frame where the device is too busy to evaluate at all (SD writes, MSU-1 streaming, a large
on-demand response) is simply missed. It is not reported as a skip.

### 8.5 `$C0` watcher event (out-of-band)

Response frame with `op = $C0`, an out-of-band `seq`, and `status = OK`.

Payload:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `wid u8` |
| 1 | 1 | `b u8`: the value that triggered the read |
| 2 | 1 | `skipped u8`: fires skipped since this watcher's previous event, at most 255 |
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

## 10. Ordering guarantees

1. On-demand responses arrive in request order, one per request.
2. Frames never interleave.
3. No event for watcher `w` arrives before the response to the `$40` that registered it.
4. No event for `w` arrives after the response to the `$41`, `$42` or `$00` that removed it.
5. The out-of-band `seq` increases by exactly 1 per out-of-band frame. A gap means lost data; the
   host should reset the session.

## 11. Flow control and host requirements

- The host may pipeline any number of requests. When the device's receive buffer is full, it stops
  accepting USB OUT packets (NAK), and host writes block until there is room.
- The device may block while sending if the host is not reading. **The host must read
  continuously**, from a reader that does not depend on its writes completing, or the two sides
  can deadlock.
- **Stall timeout.** If the host stops reading while the device has data to send, or stops sending
  in the middle of a request, for 1 second, the device ends the session (as for BREAK). While the
  device waits, the game loop is blocked: SRAM auto-save and the SNES reset button wait too.
- The device handles up to 8 requests per pass of its main loop, evaluating watchers between
  requests.
- The device sends a partly filled USB packet as soon as it has nothing more to send. It does not
  wait to fill 64 bytes.
- On a protocol error the host cannot recover from (for example an out-of-band `seq` gap or an
  unexpected `op`), the host should BREAK and enter Remex again.

## 12. Firmware requirements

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

## 13. Emulated devices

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

## 14. Example

All bytes in hex. The session has just been entered.

Define set 0 with two regions, `$F50010` (2 bytes) and `$E00000` (256 bytes):

    → 10 00 0A 00  00 02  10 00 F5 02  00 00 E0 00
    ← 10 00 00 02 00  02 01                          total = 258

Read set 0:

    → 20 01 01 00  00
    ← 20 01 00 02 01  <258 data bytes>

Register watcher 0 on `b_addr = $E00100`, `k = 2`, `n = 1`, using set 0 (fires when `b & 3 == 1`):

    → 40 02 07 00  00  00 01 E0  02  01  00
    ← 40 02 00 00 00

The counter reaches 5. The first out-of-band event:

    ← C0 00 00 05 01  00 05 00  <258 data bytes>    len = 3 + 258 = 261
