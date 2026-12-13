/* sd2snes - SD card based universal cartridge for the SNES

   This program is free software; you can redistribute it and/or modify
   it under the terms of the GNU General Public License as published by
   the Free Software Foundation; version 2 of the License only.

   This program is distributed in the hope that it will be useful,
   but WITHOUT ANY WARRANTY; without even the implied warranty of
   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
   GNU General Public License for more details.

   You should have received a copy of the GNU General Public License
   along with this program; if not, write to the Free Software
   Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA

   remex.c: Remex (Retro Memory Extensions) protocol: framed, pipelined
            requests, region sets, watchers. The filesystem opcodes are in
            remexfs.c. See REMEX.md for the specification.

   Everything here runs in main loop context. The USB IRQ only moves bytes
   between the endpoints and the CDC stream rings (cdcuser.c).
*/

#include <string.h>
#include "config.h"
#include "uart.h"
#include "memory.h"
#include "smc.h"
#include "snes.h"
#include "msu1.h"
#include "fileops.h"
#include "cfg.h"
#include "led.h"
#include "timer.h"
#include "cdcuser.h"
#include "fpga.h"
#include "fpga_spi.h"
#include "usbinterface.h"
#include "version.h"
#include "remex.h"
#include "remex_int.h"
#include "remexfs.h"
#include "remexpath.h"

#define REMEX_VERSION          (1)
#define REMEX_MAX_SETS         (32)
#define REMEX_MAX_WATCHERS     (16)
#define REMEX_REGION_POOL      (256)
/* requests handled per remex_service call; watchers are evaluated
   between requests */
#define REMEX_REQS_PER_SERVICE (8)
/* the session ends if the host stops sending a started request, or stops
   reading, for this long */
#define REMEX_STALL_TICKS      (MS_TO_TICKS(1000))
/* watchers sharing a b_addr share one read of b per pass; b is read again
   only once this long has passed since, so that a frame may have been
   missed (one frame is 16.6 ms at 60 Hz, 20 ms at 50 Hz) */
#define REMEX_WATCH_REREAD_MS  (16)

#define REMEX_OP_EXIT          (0x00)
#define REMEX_OP_HELLO         (0x01)
#define REMEX_OP_AUTOSAVE      (0x02)
#define REMEX_OP_SYNC_SRAM     (0x03)
#define REMEX_OP_INFO          (0x04)
#define REMEX_OP_RESET         (0x05)
#define REMEX_OP_MENU_RESET    (0x06)
#define REMEX_OP_BOOT          (0x07)
#define REMEX_OP_SET_DEFINE    (0x10)
#define REMEX_OP_SET_FREE      (0x11)
#define REMEX_OP_SET_CLEAR     (0x12)
#define REMEX_OP_READ          (0x20)
#define REMEX_OP_WRITE         (0x30)
#define REMEX_OP_WATCH_ADD     (0x40)
#define REMEX_OP_WATCH_REMOVE  (0x41)
#define REMEX_OP_WATCH_CLEAR   (0x42)
#define REMEX_OP_CMD_READ      (0x50)
#define REMEX_OP_CMD_WRITE     (0x51)
#define REMEX_OP_FS_FIRST      (0x60)
#define REMEX_OP_FS_LAST       (0x6F)
#define REMEX_OP_WATCH_EVENT   (0xC0)

#define REMEX_CHANNEL_OOB      (0x80)

/* CMD space: the FPGA's 1 KiB snescmd block RAM, as the SNES sees it at
   $2A00-$2DFF in banks $00-$3F/$80-$BF */
#define REMEX_CMD_START        (0x2A00)
#define REMEX_CMD_END          (0x2E00)
/* first byte of the NMI exec hook; non-zero arms the hook */
#define REMEX_CMD_EXE          (SNESCMD_EXE)

/* A region is stored as it is sent: addr u24 LE, size u8 (0 = 256), which
   reads as one little-endian u32: addr | size << 24. */
typedef uint32_t remex_region_t;

struct remex_set {
  uint16_t start;   /* first region in remex_pool */
  uint8_t  count;   /* 0 = not defined */
  uint8_t  refs;    /* watchers using this set */
  uint16_t total;   /* sum of the region sizes (at most 255 * 256) */
};

struct remex_watcher {
  uint32_t b_addr;
  uint8_t  used;
  uint8_t  mask;     /* 2^k - 1; 0 for k = 0, which fires on every change of b */
  uint8_t  n;
  uint8_t  set;
  uint8_t  last;     /* b at the last evaluation (or at registration) */
  uint8_t  skipped;  /* fires skipped since the last event */
};

extern snes_romprops_t romprops;
extern cfg_t CFG;

static uint8_t remex_is_active = 0;
static uint8_t remex_is_busy = 0;
static uint8_t remex_abort = 0;      /* stop the current operation: session ends */
static uint8_t remex_exit = 0;       /* $00 handled: session ends */
static uint8_t remex_expect_seq = 0;
static uint8_t remex_oob_seq = 0;
static uint8_t remex_game_active = REMEX_IN_MENU;
/* the command for the main loop that the current pass produced (a reset or
   a ROM started), returned by remex_service */
static int remex_cmd = 0;
static uint8_t remex_watcher_count = 0;
/* a request header read but held for the next pass (the per-pass limit on
   filesystem requests) */
static uint8_t remex_held_hdr[4];
static uint8_t remex_held = 0;

/* The tables and buffers live in AHB RAM, which is not zeroed at startup:
   remex_reset clears them before a session starts. */
static remex_region_t remex_pool[REMEX_REGION_POOL] IN_AHBRAM;
static uint16_t remex_pool_used = 0;
static struct remex_set remex_sets[REMEX_MAX_SETS] IN_AHBRAM;
static struct remex_watcher remex_watchers[REMEX_MAX_WATCHERS] IN_AHBRAM;

/* data staging for memory reads and writes */
static uint8_t remex_buf[256] IN_AHBRAM;
/* current_filename before a boot, restored if the ROM fails to load */
static char remex_prev_rom[258] IN_AHBRAM;

static inline uint32_t region_addr(remex_region_t r) {
  return r & 0xFFFFFF;
}

static inline uint16_t region_size(remex_region_t r) {
  uint16_t size = r >> 24;
  return size ? size : 256;
}

static inline remex_region_t region_decode(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int region_valid(remex_region_t r) {
  return region_addr(r) + region_size(r) <= 0x1000000;
}

/*****************************************************************************
 * byte stream I/O (blocking, with abort and stall detection)
 *****************************************************************************/

void remex_end_session(void) {
  remex_abort = 1;
}

int remex_game_running(void) {
  return remex_game_active;
}

static int remex_should_stop(void) {
  if (usbint_reset_pending()) remex_abort = 1;
  return remex_abort;
}

/* receive exactly n bytes; dst may be NULL to discard them */
int remex_rx(uint8_t *dst, uint32_t n) {
  uint8_t scratch[32];
  tick_t last = getticks();
  while (n) {
    if (remex_should_stop()) return -1;
    uint32_t got = CDC_RxRead(dst ? dst : scratch, dst ? n : (n < sizeof(scratch) ? n : sizeof(scratch)));
    if (got) {
      if (dst) dst += got;
      n -= got;
      last = getticks();
      continue;
    }
    CDC_Poll();
    if ((tick_t)(getticks() - last) > REMEX_STALL_TICKS) {
      remex_abort = 1;
      return -1;
    }
  }
  return 0;
}

int remex_skip(uint32_t n) {
  return remex_rx(NULL, n);
}

/* queue exactly n bytes for sending */
int remex_tx(const uint8_t *src, uint32_t n) {
  tick_t last = getticks();
  while (n) {
    if (remex_should_stop()) return -1;
    uint32_t put = CDC_TxWrite(src, n);
    if (put) {
      src += put;
      n -= put;
      last = getticks();
      continue;
    }
    CDC_Poll();
    if ((tick_t)(getticks() - last) > REMEX_STALL_TICKS) {
      remex_abort = 1;
      return -1;
    }
  }
  return 0;
}

int remex_tx_header(uint8_t op, uint8_t seq, uint8_t status, uint16_t len) {
  uint8_t hdr[5] = { op, seq, status, len & 0xFF, len >> 8 };
  return remex_tx(hdr, sizeof(hdr));
}

/* empty response */
void remex_reply(uint8_t op, uint8_t seq, uint8_t status) {
  remex_tx_header(op, seq, status, 0);
}

/* response with a one-byte payload */
void remex_reply_u8(uint8_t op, uint8_t seq, uint8_t status, uint8_t value) {
  if (remex_tx_header(op, seq, status, 1)) return;
  remex_tx(&value, 1);
}

/* discard the rest of a request's payload and send an error */
void remex_fail(uint8_t op, uint8_t seq, uint32_t remaining, uint8_t status) {
  if (remex_skip(remaining)) return;
  remex_reply(op, seq, status);
}

/* read a fixed-size payload; on a length mismatch reply BAD_LENGTH */
static int remex_rx_fixed(uint8_t op, uint8_t seq, uint16_t len, uint8_t *dst, uint16_t want) {
  if (len != want) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return -1;
  }
  return remex_rx(dst, want);
}

/* send size bytes of FPGA memory at addr, read straight into the transmit
   ring */
static int remex_tx_mem(uint32_t addr, uint32_t size) {
  tick_t last = getticks();
  while (size) {
    if (remex_should_stop()) return -1;
    uint32_t n;
    uint8_t *dst = CDC_TxReserve(size, &n);
    if (n) {
      sram_readblock(dst, addr, n);
      CDC_TxCommit(n);
      addr += n;
      size -= n;
      last = getticks();
      continue;
    }
    CDC_Poll();
    if ((tick_t)(getticks() - last) > REMEX_STALL_TICKS) {
      remex_abort = 1;
      return -1;
    }
  }
  return 0;
}

/* send the bytes of a list of regions */
static int remex_tx_regions(const remex_region_t *regions, uint8_t count) {
  for (uint8_t i = 0; i < count; i++) {
    if (remex_tx_mem(region_addr(regions[i]), region_size(regions[i]))) return -1;
  }
  return 0;
}

/* receive data for one region and write it */
static int remex_rx_region_write(uint32_t addr, uint16_t size) {
  while (size) {
    uint16_t chunk = size < sizeof(remex_buf) ? size : sizeof(remex_buf);
    if (remex_rx(remex_buf, chunk)) return -1;
    sram_writeblock(remex_buf, addr, chunk);
    addr += chunk;
    size -= chunk;
  }
  return 0;
}

/*****************************************************************************
 * session control
 *****************************************************************************/

static uint8_t remex_state_flags(void) {
  return (cfg_is_autosave_enabled() ? 0x01 : 0)
       | (cfg_get_autosave_override() >= 0 ? 0x02 : 0);
}

static void remex_send_hello(uint8_t seq, const uint8_t *nonce) {
  uint8_t p[20];
  uint32_t fwver = CONFIG_FWVER;
  memcpy(p, nonce, 4);
  p[4]  = REMEX_VERSION;
  p[5]  = REMEX_MAX_SETS;
  p[6]  = REMEX_MAX_WATCHERS;
  p[7]  = remex_state_flags();
  p[8]  = REMEX_REGION_POOL & 0xFF;
  p[9]  = REMEX_REGION_POOL >> 8;
  p[10] = fwver & 0xFF;
  p[11] = (fwver >> 8) & 0xFF;
  p[12] = (fwver >> 16) & 0xFF;
  p[13] = (fwver >> 24) & 0xFF;
  p[14] = 0;
  p[15] = 0;
  p[16] = REMEX_FEATURE_FS | REMEX_FEATURE_INFO | REMEX_FEATURE_RESET
        | REMEX_FEATURE_MENU_RESET | REMEX_FEATURE_BOOT;
  p[17] = 0;
  p[18] = 0;
  p[19] = 0;
  if (remex_tx_header(REMEX_OP_HELLO, seq, REMEX_OK, sizeof(p))) return;
  remex_tx(p, sizeof(p));
}

static void op_exit(uint8_t op, uint8_t seq, uint16_t len) {
  if (len) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  remex_reply(op, seq, REMEX_OK);
  // the response must be on its way before the port returns to legacy mode
  CDC_TxFlush();
  tick_t start = getticks();
  while (!CDC_TxIdle()) {
    if (remex_should_stop()) return;
    CDC_Poll();
    if ((tick_t)(getticks() - start) > REMEX_STALL_TICKS) break;
  }
  remex_exit = 1;
}

static void op_hello(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t nonce[4];
  if (remex_rx_fixed(op, seq, len, nonce, 4)) return;
  remex_send_hello(seq, nonce);
}

static void op_autosave(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t mode;
  if (remex_rx_fixed(op, seq, len, &mode, 1)) return;
  if (mode > 2) {
    remex_reply(op, seq, REMEX_BAD_ARGUMENT);
    return;
  }
  cfg_set_autosave_override(mode == 2 ? -1 : (int8_t)mode);
  remex_reply_u8(op, seq, REMEX_OK, remex_state_flags());
}

static void op_sync_sram(uint8_t op, uint8_t seq, uint16_t len) {
  if (len) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  if (!remex_game_active || !romprops.sramsize_bytes) {
    remex_reply(op, seq, REMEX_NOT_AVAILABLE);
    return;
  }
  if (romprops.has_msu1 && !is_msu_free_to_save()) {
    remex_reply(op, seq, REMEX_BUSY);
    return;
  }
  writeled(1);
  save_srm(file_lfn, romprops.ramsize_bytes, SRAM_SAVE_ADDR);
  writeled(0);
  if (file_res) {
    remex_reply_u8(op, seq, REMEX_IO_ERROR, file_res);
    return;
  }
  autosave_mark_saved();
  remex_reply(op, seq, REMEX_OK);
}

/*****************************************************************************
 * console control and device information
 *****************************************************************************/

static void op_info(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t p[10];
  if (len) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  uint32_t fwver = CONFIG_FWVER;
  uint16_t cfg = 0;
  if (CFG.enable_ingame_hook) cfg |= 0x0001;
  if (CFG.enable_ingame_hook && CFG.enable_ingame_savestate) cfg |= 0x0002;
  const char *version = CONFIG_VERSION;
  const char *name = DEVICE_NAME;
  uint8_t version_len = strlen(version);
  uint8_t name_len = strlen(name);
  uint16_t rom_len = remex_utf8_len(current_filename);

  p[0] = fwver & 0xFF;
  p[1] = (fwver >> 8) & 0xFF;
  p[2] = (fwver >> 16) & 0xFF;
  p[3] = (fwver >> 24) & 0xFF;
  p[4] = current_features & 0xFF;
  p[5] = current_features >> 8;
  p[6] = cfg & 0xFF;
  p[7] = cfg >> 8;
  p[8] = (remex_game_active ? 0x01 : 0) | (remex_game_active == REMEX_IN_MSU1_GAME ? 0x02 : 0);
  p[9] = 0;
  if (remex_tx_header(op, seq, REMEX_OK, sizeof(p) + 1 + version_len + 1 + name_len + 2 + rom_len)) return;
  if (remex_tx(p, sizeof(p))) return;
  if (remex_tx(&version_len, 1) || remex_tx((const uint8_t *)version, version_len)) return;
  if (remex_tx(&name_len, 1) || remex_tx((const uint8_t *)name, name_len)) return;
  uint8_t l[2] = { rom_len & 0xFF, rom_len >> 8 };
  if (remex_tx(l, 2)) return;
  // CP1252 to UTF-8 in pieces, through remex_buf
  const char *s = current_filename;
  while (*s) {
    char piece[64];
    uint8_t n = 0;
    while (s[n] && n < sizeof(piece) - 1) { piece[n] = s[n]; n++; }
    piece[n] = 0;
    uint16_t out = remex_utf8_len(piece);
    remex_utf8_put(piece, remex_buf);
    if (remex_tx(remex_buf, out)) return;
    s += n;
  }
}

/* The reset itself is done by the loop that called remex_service, which
   returns as soon as this response is queued. */
static void op_reset(uint8_t op, uint8_t seq, uint16_t len) {
  if (len) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  remex_reply(op, seq, REMEX_OK);
  remex_cmd = SNES_CMD_RESET;
}

static void op_menu_reset(uint8_t op, uint8_t seq, uint16_t len) {
  if (len) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  remex_reply(op, seq, REMEX_OK);
  // the menu is running already: nothing to do
  if (remex_game_active) remex_cmd = SNES_CMD_RESET_TO_MENU;
}

/* Load the ROM at path and start it, as the menu does, and as the legacy
   BOOT does. Called from the menu, or from the game loop (not the MSU-1 loop:
   remex_service first returns to the menu for that). The current game's SRAM
   is saved before its memory is replaced. */
void remex_boot(uint8_t op, uint8_t seq, const char *path) {
  uint8_t in_game = remex_game_active;
  strncpy(remex_prev_rom, current_filename, sizeof(remex_prev_rom) - 1);
  remex_prev_rom[sizeof(remex_prev_rom) - 1] = 0;

  assert_reset();
  if (in_game && romprops.sramsize_bytes && fpga_test() == FPGA_TEST_TOKEN) {
    writeled(1);
    save_srm(file_lfn, romprops.ramsize_bytes, SRAM_SAVE_ADDR);
    writeled(0);
  }
  file_res = FR_OK;
  if (!load_rom((uint8_t *)path, 0, LOADROM_WITH_SRAM | LOADROM_WITH_FPGA)) {
    uint8_t res = file_res ? file_res : FR_INT_ERR;
    strcpy(current_filename, remex_prev_rom);
    if (in_game) {
      // The old game may be partly replaced: return to the menu. Its SRAM
      // was saved above; do not save it again over a different size.
      romprops.sramsize_bytes = 0;
      remex_cmd = SNES_CMD_RESET_TO_MENU;
    } else {
      // the menu's memory is untouched: it starts again
      deassert_reset();
    }
    remex_reply_u8(op, seq, REMEX_IO_ERROR, res);
    return;
  }
  strncpy((char *)file_lfn, path, sizeof(file_lfn) - 1);
  file_lfn[sizeof(file_lfn) - 1] = 0;
  cfg_add_listed_game(LAST_FILE, file_lfn, true);
  init(file_lfn);
  deassert_reset();
  remex_cmd = SNES_CMD_GAMELOOP;
  remex_reply(op, seq, REMEX_OK);
}

/*****************************************************************************
 * region sets and memory access
 *****************************************************************************/

static void op_set_define(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t hdr[2];
  if (len < 2) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  if (remex_rx(hdr, 2)) return;
  uint8_t id = hdr[0];
  uint8_t count = hdr[1];
  uint16_t remaining = len - 2;

  if (remaining != 4 * (uint16_t)count) { remex_fail(op, seq, remaining, REMEX_BAD_LENGTH); return; }
  if (id >= REMEX_MAX_SETS)                { remex_fail(op, seq, remaining, REMEX_ID_RANGE); return; }
  if (remex_sets[id].count)                { remex_fail(op, seq, remaining, REMEX_ID_IN_USE); return; }
  if (count == 0)                       { remex_fail(op, seq, remaining, REMEX_BAD_ARGUMENT); return; }
  if (remex_pool_used + count > REMEX_REGION_POOL) { remex_fail(op, seq, remaining, REMEX_NO_RESOURCES); return; }

  // receive the regions straight into the free end of the pool; they only
  // become part of the pool when the set is committed
  uint32_t total = 0;
  uint8_t bad = 0;
  for (uint8_t i = 0; i < count; i++) {
    uint8_t raw[4];
    if (remex_rx(raw, 4)) return;
    remex_region_t r = region_decode(raw);
    if (!region_valid(r)) bad = 1;
    remex_pool[remex_pool_used + i] = r;
    total += region_size(r);
  }
  if (bad) {
    remex_reply(op, seq, REMEX_BAD_ADDRESS);
    return;
  }

  remex_sets[id].start = remex_pool_used;
  remex_sets[id].count = count;
  remex_sets[id].refs = 0;
  remex_sets[id].total = total;
  remex_pool_used += count;

  if (remex_tx_header(op, seq, REMEX_OK, 2)) return;
  uint8_t t[2] = { total & 0xFF, total >> 8 };
  remex_tx(t, 2);
}

static void remex_set_free(uint8_t id) {
  struct remex_set *set = &remex_sets[id];
  uint16_t start = set->start;
  uint8_t count = set->count;
  // compact the pool
  memmove(&remex_pool[start], &remex_pool[start + count], (remex_pool_used - start - count) * sizeof(remex_region_t));
  remex_pool_used -= count;
  for (uint8_t i = 0; i < REMEX_MAX_SETS; i++) {
    if (remex_sets[i].count && remex_sets[i].start > start) remex_sets[i].start -= count;
  }
  set->count = 0;
  set->total = 0;
  set->refs = 0;
}

static void op_set_free(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t id;
  if (remex_rx_fixed(op, seq, len, &id, 1)) return;
  if (id >= REMEX_MAX_SETS)     { remex_reply(op, seq, REMEX_ID_RANGE); return; }
  if (!remex_sets[id].count)    { remex_reply(op, seq, REMEX_ID_NOT_FOUND); return; }
  if (remex_sets[id].refs)      { remex_reply(op, seq, REMEX_SET_IN_USE); return; }
  remex_set_free(id);
  remex_reply(op, seq, REMEX_OK);
}

static void op_set_clear(uint8_t op, uint8_t seq, uint16_t len) {
  if (len) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  for (uint8_t i = 0; i < REMEX_MAX_SETS; i++) {
    if (remex_sets[i].count && remex_sets[i].refs) {
      remex_reply(op, seq, REMEX_SET_IN_USE);
      return;
    }
  }
  memset(remex_sets, 0, sizeof(remex_sets));
  remex_pool_used = 0;
  remex_reply(op, seq, REMEX_OK);
}

static void op_read_set(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t id;
  if (remex_rx_fixed(op, seq, len, &id, 1)) return;
  if (id >= REMEX_MAX_SETS)  { remex_reply(op, seq, REMEX_ID_RANGE); return; }
  if (!remex_sets[id].count) { remex_reply(op, seq, REMEX_ID_NOT_FOUND); return; }
  struct remex_set *set = &remex_sets[id];
  if (remex_tx_header(op, seq, REMEX_OK, set->total)) return;
  remex_tx_regions(&remex_pool[set->start], set->count);
}

static void op_read_inline(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t count = op & 0x0F;
  uint8_t raw[4 * 15];
  remex_region_t regions[15];
  uint32_t total = 0;
  uint8_t bad = 0;

  if (remex_rx_fixed(op, seq, len, raw, 4 * count)) return;
  for (uint8_t i = 0; i < count; i++) {
    regions[i] = region_decode(&raw[4 * i]);
    if (!region_valid(regions[i])) bad = 1;
    total += region_size(regions[i]);
  }
  if (bad) {
    remex_reply(op, seq, REMEX_BAD_ADDRESS);
    return;
  }
  if (remex_tx_header(op, seq, REMEX_OK, total)) return;
  remex_tx_regions(regions, count);
}

static void op_write_set(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t id;
  if (len < 1) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  if (remex_rx(&id, 1)) return;
  uint16_t remaining = len - 1;
  if (id >= REMEX_MAX_SETS)              { remex_fail(op, seq, remaining, REMEX_ID_RANGE); return; }
  if (!remex_sets[id].count)             { remex_fail(op, seq, remaining, REMEX_ID_NOT_FOUND); return; }
  if (remaining != remex_sets[id].total) { remex_fail(op, seq, remaining, REMEX_BAD_LENGTH); return; }

  struct remex_set *set = &remex_sets[id];
  for (uint8_t i = 0; i < set->count; i++) {
    remex_region_t r = remex_pool[set->start + i];
    if (remex_rx_region_write(region_addr(r), region_size(r))) return;
  }
  remex_reply(op, seq, REMEX_OK);
}

/* inline writes are applied as they arrive; a malformed request may leave
   the regions before the bad one written */
static void op_write_inline(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t count = op & 0x0F;
  uint32_t remaining = len;

  for (uint8_t i = 0; i < count; i++) {
    uint8_t raw[4];
    if (remaining < 4) { remex_fail(op, seq, remaining, REMEX_BAD_LENGTH); return; }
    if (remex_rx(raw, 4)) return;
    remaining -= 4;
    remex_region_t r = region_decode(raw);
    uint16_t size = region_size(r);
    if (remaining < size) { remex_fail(op, seq, remaining, REMEX_BAD_LENGTH); return; }
    if (!region_valid(r)) { remex_fail(op, seq, remaining, REMEX_BAD_ADDRESS); return; }
    if (remex_rx_region_write(region_addr(r), size)) return;
    remaining -= size;
  }
  if (remaining) {
    remex_fail(op, seq, remaining, REMEX_BAD_LENGTH);
    return;
  }
  remex_reply(op, seq, REMEX_OK);
}

/*****************************************************************************
 * CMD space
 *****************************************************************************/

static void op_cmd_read(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t p[4];
  if (remex_rx_fixed(op, seq, len, p, 4)) return;
  uint16_t addr = p[0] | ((uint16_t)p[1] << 8);
  uint16_t size = p[2] | ((uint16_t)p[3] << 8);
  if (size == 0) { remex_reply(op, seq, REMEX_BAD_ARGUMENT); return; }
  if (addr < REMEX_CMD_START || (uint32_t)addr + size > REMEX_CMD_END) {
    remex_reply(op, seq, REMEX_BAD_ADDRESS);
    return;
  }
  if (remex_tx_header(op, seq, REMEX_OK, size)) return;
  while (size) {
    uint16_t chunk = size < sizeof(remex_buf) ? size : sizeof(remex_buf);
    snescmd_readblock(remex_buf, addr, chunk);
    if (remex_tx(remex_buf, chunk)) return;
    addr += chunk;
    size -= chunk;
  }
}

/* Writes go in ascending address order, except that a byte for $2C00 is
   written last, after everything else in the request. Writing it non-zero
   arms the NMI exec hook, so a single request can install a whole routine
   without the SNES ever entering a partly written one. If the request is
   abandoned (stall, BREAK), the $2C00 byte is not written. */
static void op_cmd_write(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t p[2];
  if (len < 3) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  if (remex_rx(p, 2)) return;
  uint16_t addr = p[0] | ((uint16_t)p[1] << 8);
  uint16_t size = len - 2;
  if (addr < REMEX_CMD_START || (uint32_t)addr + size > REMEX_CMD_END) {
    remex_fail(op, seq, size, REMEX_BAD_ADDRESS);
    return;
  }

  int16_t exe = -1;
  while (size) {
    uint16_t chunk = size < sizeof(remex_buf) ? size : sizeof(remex_buf);
    if (remex_rx(remex_buf, chunk)) return;
    if (addr <= REMEX_CMD_EXE && REMEX_CMD_EXE < addr + chunk) {
      uint16_t at = REMEX_CMD_EXE - addr;
      exe = remex_buf[at];
      if (at) snescmd_writeblock(remex_buf, addr, at);
      if (at + 1 < chunk) snescmd_writeblock(remex_buf + at + 1, REMEX_CMD_EXE + 1, chunk - at - 1);
    } else {
      snescmd_writeblock(remex_buf, addr, chunk);
    }
    addr += chunk;
    size -= chunk;
  }
  if (exe >= 0) snescmd_writebyte((uint8_t)exe, REMEX_CMD_EXE);
  remex_reply(op, seq, REMEX_OK);
}

/*****************************************************************************
 * watchers
 *****************************************************************************/

static void op_watch_add(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t p[7];
  if (remex_rx_fixed(op, seq, len, p, 7)) return;
  uint8_t wid = p[0];
  uint32_t b_addr = (uint32_t)p[1] | ((uint32_t)p[2] << 8) | ((uint32_t)p[3] << 16);
  uint8_t k = p[4];
  uint8_t n = p[5];
  uint8_t set = p[6];

  if (wid >= REMEX_MAX_WATCHERS || set >= REMEX_MAX_SETS) { remex_reply(op, seq, REMEX_ID_RANGE); return; }
  if (remex_watchers[wid].used)                         { remex_reply(op, seq, REMEX_ID_IN_USE); return; }
  if (!remex_sets[set].count)                           { remex_reply(op, seq, REMEX_ID_NOT_FOUND); return; }
  if (k > 8 || (uint16_t)n >= (1u << k))              { remex_reply(op, seq, REMEX_BAD_ARGUMENT); return; }

  struct remex_watcher *w = &remex_watchers[wid];
  w->b_addr = b_addr;
  w->mask = (uint8_t)((1u << k) - 1);
  w->n = n;
  w->set = set;
  w->skipped = 0;
  // the current value of b does not fire, even if it matches
  w->last = sram_readbyte(b_addr);
  w->used = 1;
  remex_sets[set].refs++;
  remex_watcher_count++;
  remex_reply(op, seq, REMEX_OK);
}

static void remex_watch_remove(uint8_t wid) {
  struct remex_watcher *w = &remex_watchers[wid];
  remex_sets[w->set].refs--;
  w->used = 0;
  remex_watcher_count--;
}

static void op_watch_remove(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t wid;
  if (remex_rx_fixed(op, seq, len, &wid, 1)) return;
  if (wid >= REMEX_MAX_WATCHERS)  { remex_reply(op, seq, REMEX_ID_RANGE); return; }
  if (!remex_watchers[wid].used)  { remex_reply(op, seq, REMEX_ID_NOT_FOUND); return; }
  remex_watch_remove(wid);
  remex_reply(op, seq, REMEX_OK);
}

static void op_watch_clear(uint8_t op, uint8_t seq, uint16_t len) {
  if (len) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  for (uint8_t i = 0; i < REMEX_MAX_WATCHERS; i++) {
    if (remex_watchers[i].used) remex_watch_remove(i);
  }
  remex_reply(op, seq, REMEX_OK);
}

static void remex_skip_add(struct remex_watcher *w, uint32_t n) {
  uint32_t s = w->skipped + n;
  w->skipped = s > 255 ? 255 : s;
}

/* Fire watcher wid for b: send an event, or count a skip if the host is
   behind. Returns 1 if an event was sent. */
static int remex_watch_fire(uint8_t wid, uint8_t b) {
  struct remex_watcher *w = &remex_watchers[wid];
  struct remex_set *set = &remex_sets[w->set];

  // skip rather than block when the host is behind
  if (CDC_TxFree() < CDC_TxSize() / 2) {
    remex_skip_add(w, 1);
    return 0;
  }
  if (remex_tx_header(REMEX_OP_WATCH_EVENT, remex_oob_seq++, REMEX_OK, 3 + set->total)) return 1;
  uint8_t p[3] = { wid, b, w->skipped };
  w->skipped = 0;
  if (remex_tx(p, 3)) return 1;
  remex_tx_regions(&remex_pool[set->start], set->count);
  return 1;
}

/* How many values strictly between last and b, counting upward modulo 256,
   match (v & mask) == n: the matching frames b passed over, if it counts
   frames. */
static uint32_t remex_watch_passed(const struct remex_watcher *w, uint8_t last, uint8_t b) {
  uint32_t d = (uint8_t)(b - last);
  uint32_t period = (uint32_t)w->mask + 1;
  // first step t >= 1 with ((last + t) & mask) == n
  uint32_t t0 = ((uint8_t)(w->n - last - 1) & w->mask) + 1;
  if (d < 1 + t0) return 0;
  return (d - 1 - t0) / period + 1;
}

/* A free-running clock in SysTick counts (wraps): the 10 ms tick count plus
   the position within the current tick. */
static uint32_t remex_clock(void) {
  tick_t t;
  uint32_t v;
  do {
    t = getticks();
    v = SysTick->VAL;
  } while (t != getticks());
  return (uint32_t)t * (SysTick->LOAD + 1) + (SysTick->LOAD - v);
}

/* One evaluation pass over all watchers, in ascending wid order. Watchers
   with the same b_addr share one read of b. It is read again only when
   REMEX_WATCH_REREAD_MS have passed since the read (after long events
   earlier in the pass), when b may have moved by more than one frame. */
static void remex_watch_pass(void) {
  uint32_t cache_addr[REMEX_MAX_WATCHERS];
  uint32_t cache_time[REMEX_MAX_WATCHERS];
  uint8_t  cache_val[REMEX_MAX_WATCHERS];
  uint8_t  cached = 0;
  uint8_t  i, j;

  if (!remex_watcher_count) return;
  // SysTick->LOAD + 1 counts make one 10 ms tick
  uint32_t reread = (SysTick->LOAD + 1) / 10 * REMEX_WATCH_REREAD_MS;

  for (i = 0; i < REMEX_MAX_WATCHERS && !remex_abort; i++) {
    struct remex_watcher *w = &remex_watchers[i];
    if (!w->used) continue;

    for (j = 0; j < cached && cache_addr[j] != w->b_addr; j++);
    if (j == cached) {
      cache_addr[cached++] = w->b_addr;
      cache_time[j] = remex_clock();
      cache_val[j] = sram_readbyte(w->b_addr);
    } else {
      uint32_t now = remex_clock();
      if (now - cache_time[j] >= reread) {
        cache_time[j] = now;
        cache_val[j] = sram_readbyte(w->b_addr);
      }
    }
    uint8_t b = cache_val[j];

    if (b == w->last) continue;
    remex_skip_add(w, remex_watch_passed(w, w->last, b));
    w->last = b;
    if ((b & w->mask) == w->n) remex_watch_fire(i, b);
  }
}

/*****************************************************************************
 * request dispatch
 *****************************************************************************/

static void remex_dispatch(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t rop = op & ~REMEX_CHANNEL_OOB;

  if (seq != remex_expect_seq) {
    uint8_t expected = remex_expect_seq;
    remex_expect_seq = seq + 1;
    if (remex_skip(len)) return;
    remex_reply_u8(rop, seq, REMEX_BAD_SEQ, expected);
    return;
  }
  remex_expect_seq = seq + 1;

  if (!(op & REMEX_CHANNEL_OOB)) {
    switch (op) {
      case REMEX_OP_EXIT:         op_exit(op, seq, len); return;
      case REMEX_OP_HELLO:        op_hello(op, seq, len); return;
      case REMEX_OP_AUTOSAVE:     op_autosave(op, seq, len); return;
      case REMEX_OP_SYNC_SRAM:    op_sync_sram(op, seq, len); return;
      case REMEX_OP_INFO:         op_info(op, seq, len); return;
      case REMEX_OP_RESET:        op_reset(op, seq, len); return;
      case REMEX_OP_MENU_RESET:   op_menu_reset(op, seq, len); return;
      case REMEX_OP_BOOT:         remexfs_boot(op, seq, len); return;
      case REMEX_OP_SET_DEFINE:   op_set_define(op, seq, len); return;
      case REMEX_OP_SET_FREE:     op_set_free(op, seq, len); return;
      case REMEX_OP_SET_CLEAR:    op_set_clear(op, seq, len); return;
      case REMEX_OP_WATCH_ADD:    op_watch_add(op, seq, len); return;
      case REMEX_OP_WATCH_REMOVE: op_watch_remove(op, seq, len); return;
      case REMEX_OP_WATCH_CLEAR:  op_watch_clear(op, seq, len); return;
      case REMEX_OP_CMD_READ:     op_cmd_read(op, seq, len); return;
      case REMEX_OP_CMD_WRITE:    op_cmd_write(op, seq, len); return;
      default: break;
    }
    if (op >= REMEX_OP_FS_FIRST && op <= REMEX_OP_FS_LAST) {
      remexfs_dispatch(op, seq, len);
      return;
    }
    if ((op & 0xF0) == REMEX_OP_READ) {
      if (op == REMEX_OP_READ) op_read_set(op, seq, len);
      else op_read_inline(op, seq, len);
      return;
    }
    if ((op & 0xF0) == REMEX_OP_WRITE) {
      if (op == REMEX_OP_WRITE) op_write_set(op, seq, len);
      else op_write_inline(op, seq, len);
      return;
    }
  }
  remex_fail(rop, seq, len, REMEX_BAD_OPCODE);
}

/*****************************************************************************
 * interface
 *****************************************************************************/

void remex_reset(void) {
  remex_is_active = 0;
  remex_abort = 0;
  remex_exit = 0;
  remex_expect_seq = 0;
  remex_oob_seq = 0;
  remex_pool_used = 0;
  remex_watcher_count = 0;
  memset(remex_sets, 0, sizeof(remex_sets));
  memset(remex_watchers, 0, sizeof(remex_watchers));
  remex_held = 0;
  cfg_set_autosave_override(-1);
  remexfs_reset();
}

void remex_start(const uint8_t *nonce) {
  uint8_t n[4];
  memcpy(n, nonce, 4);
  remex_reset();
  remex_is_active = 1;
  remex_is_busy = 1;
  remex_send_hello(0xFF, n);
  CDC_TxFlush();
  remex_is_busy = 0;
  if (remex_abort) usbint_request_reset();
}

int remex_active(void) {
  return remex_is_active;
}

int remex_busy(void) {
  return remex_is_busy;
}

void remex_set_game_active(uint8_t active) {
  remex_game_active = active;
}

int remex_service(void) {
  uint8_t *hdr = remex_held_hdr;
  uint8_t fs_requests = 0;

  remex_cmd = 0;
  if (!remex_is_active) return 0;
  remex_is_busy = 1;

  CDC_Poll();
  remex_watch_pass();
  for (int i = 0; i < REMEX_REQS_PER_SERVICE && !remex_abort && !remex_exit && !remex_cmd; i++) {
    if (!remex_held) {
      if (CDC_RxAvail() < sizeof(remex_held_hdr)) {
        CDC_Poll();
        if (CDC_RxAvail() < sizeof(remex_held_hdr)) break;
      }
      CDC_RxRead(hdr, sizeof(remex_held_hdr));
    }
    remex_held = 0;
    // While a game runs, at most one filesystem request ($61-$6F) per pass,
    // so that SD card access does not hold up the game loop: a second one
    // waits for the next pass.
    if (hdr[0] > REMEX_OP_FS_FIRST && hdr[0] <= REMEX_OP_FS_LAST && remex_game_active && fs_requests++) {
      remex_held = 1;
      break;
    }
    // The MSU-1 loop has the game's MSU-1 files open and streaming: a boot
    // from there goes through the menu. The request waits; the MSU-1 loop
    // ends, the SRAM is saved, the menu starts and the next pass handles it.
    if (hdr[0] == REMEX_OP_BOOT && remex_game_active == REMEX_IN_MSU1_GAME) {
      remex_held = 1;
      remex_cmd = SNES_CMD_RESET_TO_MENU;
      break;
    }
    remex_dispatch(hdr[0], hdr[1], hdr[2] | ((uint16_t)hdr[3] << 8));
    if (!remex_abort && !remex_exit) remex_watch_pass();
  }
  CDC_TxFlush();

  remex_is_busy = 0;
  // the reset itself is done by usbint_check_connect
  if (remex_abort || remex_exit) usbint_request_reset();
  return remex_cmd;
}
