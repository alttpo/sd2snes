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

   usbproto2.c: USB protocol v2 (framed, pipelined requests, region sets,
                watchers). See USB_PROTOCOL_V2.md for the specification.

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
#include "usbinterface.h"
#include "usbproto2.h"

#define P2_VERSION          (1)
#define P2_MAX_SETS         (32)
#define P2_MAX_WATCHERS     (16)
#define P2_REGION_POOL      (256)
/* requests handled per usbproto2_service call; watchers are evaluated
   between requests */
#define P2_REQS_PER_SERVICE (8)
/* the session ends if the host stops sending a started request, or stops
   reading, for this long */
#define P2_STALL_TICKS      (MS_TO_TICKS(1000))

#define P2_OP_EXIT          (0x00)
#define P2_OP_HELLO         (0x01)
#define P2_OP_AUTOSAVE      (0x02)
#define P2_OP_SYNC_SRAM     (0x03)
#define P2_OP_SET_DEFINE    (0x10)
#define P2_OP_SET_FREE      (0x11)
#define P2_OP_SET_CLEAR     (0x12)
#define P2_OP_READ          (0x20)
#define P2_OP_WRITE         (0x30)
#define P2_OP_WATCH_ADD     (0x40)
#define P2_OP_WATCH_REMOVE  (0x41)
#define P2_OP_WATCH_CLEAR   (0x42)
#define P2_OP_CMD_READ      (0x50)
#define P2_OP_CMD_WRITE     (0x51)
#define P2_OP_WATCH_EVENT   (0xC0)

#define P2_CHANNEL_OOB      (0x80)

/* CMD space: the FPGA's 1 KiB snescmd block RAM, as the SNES sees it at
   $2A00-$2DFF in banks $00-$3F/$80-$BF */
#define P2_CMD_START        (0x2A00)
#define P2_CMD_END          (0x2E00)
/* first byte of the NMI exec hook; non-zero arms the hook */
#define P2_CMD_EXE          (SNESCMD_EXE)

enum p2_status {
  P2_OK = 0x00,
  P2_BAD_SEQ,
  P2_BAD_OPCODE,
  P2_BAD_LENGTH,
  P2_BAD_ARGUMENT,
  P2_BAD_ADDRESS,
  P2_ID_RANGE,
  P2_ID_IN_USE,
  P2_ID_NOT_FOUND,
  P2_SET_IN_USE,
  P2_NO_RESOURCES,
  P2_BUSY,
  P2_NOT_AVAILABLE,
  P2_IO_ERROR
};

/* A region is stored as it is sent: addr u24 LE, size u8 (0 = 256), which
   reads as one little-endian u32: addr | size << 24. */
typedef uint32_t p2_region_t;

struct p2_set {
  uint16_t start;   /* first region in p2_pool */
  uint8_t  count;   /* 0 = not defined */
  uint8_t  refs;    /* watchers using this set */
  uint16_t total;   /* sum of the region sizes (at most 255 * 256) */
};

struct p2_watcher {
  uint32_t b_addr;
  uint8_t  used;
  uint8_t  mask;
  uint8_t  n;
  uint8_t  set;
  uint8_t  prev;     /* condition held at the last evaluation */
  uint8_t  skipped;  /* fires skipped since the last event */
};

extern snes_romprops_t romprops;

static uint8_t p2_active = 0;
static uint8_t p2_busy = 0;
static uint8_t p2_abort = 0;      /* stop the current operation: session ends */
static uint8_t p2_exit = 0;       /* $00 handled: session ends */
static uint8_t p2_expect_seq = 0;
static uint8_t p2_oob_seq = 0;
static uint8_t p2_game_active = 0;
static uint8_t p2_watcher_count = 0;

/* The tables and buffers live in AHB RAM, which is not zeroed at startup:
   usbproto2_reset clears them before a session starts. */
static p2_region_t p2_pool[P2_REGION_POOL] IN_AHBRAM;
static uint16_t p2_pool_used = 0;
static struct p2_set p2_sets[P2_MAX_SETS] IN_AHBRAM;
static struct p2_watcher p2_watchers[P2_MAX_WATCHERS] IN_AHBRAM;

/* data staging for memory reads and writes */
static uint8_t p2_buf[256] IN_AHBRAM;

static inline uint32_t region_addr(p2_region_t r) {
  return r & 0xFFFFFF;
}

static inline uint16_t region_size(p2_region_t r) {
  uint16_t size = r >> 24;
  return size ? size : 256;
}

static inline p2_region_t region_decode(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline int region_valid(p2_region_t r) {
  return region_addr(r) + region_size(r) <= 0x1000000;
}

/*****************************************************************************
 * byte stream I/O (blocking, with abort and stall detection)
 *****************************************************************************/

static int p2_should_stop(void) {
  if (usbint_reset_pending()) p2_abort = 1;
  return p2_abort;
}

/* receive exactly n bytes; dst may be NULL to discard them */
static int p2_rx(uint8_t *dst, uint32_t n) {
  uint8_t scratch[32];
  tick_t last = getticks();
  while (n) {
    if (p2_should_stop()) return -1;
    uint32_t got = CDC_RxRead(dst ? dst : scratch, dst ? n : (n < sizeof(scratch) ? n : sizeof(scratch)));
    if (got) {
      if (dst) dst += got;
      n -= got;
      last = getticks();
      continue;
    }
    CDC_Poll();
    if ((tick_t)(getticks() - last) > P2_STALL_TICKS) {
      p2_abort = 1;
      return -1;
    }
  }
  return 0;
}

static int p2_skip(uint32_t n) {
  return p2_rx(NULL, n);
}

/* queue exactly n bytes for sending */
static int p2_tx(const uint8_t *src, uint32_t n) {
  tick_t last = getticks();
  while (n) {
    if (p2_should_stop()) return -1;
    uint32_t put = CDC_TxWrite(src, n);
    if (put) {
      src += put;
      n -= put;
      last = getticks();
      continue;
    }
    CDC_Poll();
    if ((tick_t)(getticks() - last) > P2_STALL_TICKS) {
      p2_abort = 1;
      return -1;
    }
  }
  return 0;
}

static int p2_tx_header(uint8_t op, uint8_t seq, uint8_t status, uint16_t len) {
  uint8_t hdr[5] = { op, seq, status, len & 0xFF, len >> 8 };
  return p2_tx(hdr, sizeof(hdr));
}

/* empty response */
static void p2_reply(uint8_t op, uint8_t seq, uint8_t status) {
  p2_tx_header(op, seq, status, 0);
}

/* response with a one-byte payload */
static void p2_reply_u8(uint8_t op, uint8_t seq, uint8_t status, uint8_t value) {
  if (p2_tx_header(op, seq, status, 1)) return;
  p2_tx(&value, 1);
}

/* discard the rest of a request's payload and send an error */
static void p2_fail(uint8_t op, uint8_t seq, uint32_t remaining, uint8_t status) {
  if (p2_skip(remaining)) return;
  p2_reply(op, seq, status);
}

/* read a fixed-size payload; on a length mismatch reply BAD_LENGTH */
static int p2_rx_fixed(uint8_t op, uint8_t seq, uint16_t len, uint8_t *dst, uint16_t want) {
  if (len != want) {
    p2_fail(op, seq, len, P2_BAD_LENGTH);
    return -1;
  }
  return p2_rx(dst, want);
}

/* send the bytes of a list of regions */
static int p2_tx_regions(const p2_region_t *regions, uint8_t count) {
  for (uint8_t i = 0; i < count; i++) {
    uint32_t addr = region_addr(regions[i]);
    uint16_t size = region_size(regions[i]);
    while (size) {
      uint16_t chunk = size < sizeof(p2_buf) ? size : sizeof(p2_buf);
      sram_readblock(p2_buf, addr, chunk);
      if (p2_tx(p2_buf, chunk)) return -1;
      addr += chunk;
      size -= chunk;
    }
  }
  return 0;
}

/* receive data for one region and write it */
static int p2_rx_region_write(uint32_t addr, uint16_t size) {
  while (size) {
    uint16_t chunk = size < sizeof(p2_buf) ? size : sizeof(p2_buf);
    if (p2_rx(p2_buf, chunk)) return -1;
    sram_writeblock(p2_buf, addr, chunk);
    addr += chunk;
    size -= chunk;
  }
  return 0;
}

/*****************************************************************************
 * session control
 *****************************************************************************/

static uint8_t p2_state_flags(void) {
  return (cfg_is_autosave_enabled() ? 0x01 : 0)
       | (cfg_get_autosave_override() >= 0 ? 0x02 : 0);
}

static void p2_send_hello(uint8_t seq, const uint8_t *nonce) {
  uint8_t p[16];
  uint32_t fwver = CONFIG_FWVER;
  memcpy(p, nonce, 4);
  p[4]  = P2_VERSION;
  p[5]  = P2_MAX_SETS;
  p[6]  = P2_MAX_WATCHERS;
  p[7]  = p2_state_flags();
  p[8]  = P2_REGION_POOL & 0xFF;
  p[9]  = P2_REGION_POOL >> 8;
  p[10] = fwver & 0xFF;
  p[11] = (fwver >> 8) & 0xFF;
  p[12] = (fwver >> 16) & 0xFF;
  p[13] = (fwver >> 24) & 0xFF;
  p[14] = 0;
  p[15] = 0;
  if (p2_tx_header(P2_OP_HELLO, seq, P2_OK, sizeof(p))) return;
  p2_tx(p, sizeof(p));
}

static void op_exit(uint8_t op, uint8_t seq, uint16_t len) {
  if (len) {
    p2_fail(op, seq, len, P2_BAD_LENGTH);
    return;
  }
  p2_reply(op, seq, P2_OK);
  // the response must be on its way before the port returns to legacy mode
  CDC_TxFlush();
  tick_t start = getticks();
  while (!CDC_TxIdle()) {
    if (p2_should_stop()) return;
    CDC_Poll();
    if ((tick_t)(getticks() - start) > P2_STALL_TICKS) break;
  }
  p2_exit = 1;
}

static void op_hello(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t nonce[4];
  if (p2_rx_fixed(op, seq, len, nonce, 4)) return;
  p2_send_hello(seq, nonce);
}

static void op_autosave(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t mode;
  if (p2_rx_fixed(op, seq, len, &mode, 1)) return;
  if (mode > 2) {
    p2_reply(op, seq, P2_BAD_ARGUMENT);
    return;
  }
  cfg_set_autosave_override(mode == 2 ? -1 : (int8_t)mode);
  p2_reply_u8(op, seq, P2_OK, p2_state_flags());
}

static void op_sync_sram(uint8_t op, uint8_t seq, uint16_t len) {
  if (len) {
    p2_fail(op, seq, len, P2_BAD_LENGTH);
    return;
  }
  if (!p2_game_active || !romprops.sramsize_bytes) {
    p2_reply(op, seq, P2_NOT_AVAILABLE);
    return;
  }
  if (romprops.has_msu1 && !is_msu_free_to_save()) {
    p2_reply(op, seq, P2_BUSY);
    return;
  }
  writeled(1);
  save_srm(file_lfn, romprops.ramsize_bytes, SRAM_SAVE_ADDR);
  writeled(0);
  if (file_res) {
    p2_reply_u8(op, seq, P2_IO_ERROR, file_res);
    return;
  }
  autosave_mark_saved();
  p2_reply(op, seq, P2_OK);
}

/*****************************************************************************
 * region sets and memory access
 *****************************************************************************/

static void op_set_define(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t hdr[2];
  if (len < 2) {
    p2_fail(op, seq, len, P2_BAD_LENGTH);
    return;
  }
  if (p2_rx(hdr, 2)) return;
  uint8_t id = hdr[0];
  uint8_t count = hdr[1];
  uint16_t remaining = len - 2;

  if (remaining != 4 * (uint16_t)count) { p2_fail(op, seq, remaining, P2_BAD_LENGTH); return; }
  if (id >= P2_MAX_SETS)                { p2_fail(op, seq, remaining, P2_ID_RANGE); return; }
  if (p2_sets[id].count)                { p2_fail(op, seq, remaining, P2_ID_IN_USE); return; }
  if (count == 0)                       { p2_fail(op, seq, remaining, P2_BAD_ARGUMENT); return; }
  if (p2_pool_used + count > P2_REGION_POOL) { p2_fail(op, seq, remaining, P2_NO_RESOURCES); return; }

  // receive the regions straight into the free end of the pool; they only
  // become part of the pool when the set is committed
  uint32_t total = 0;
  uint8_t bad = 0;
  for (uint8_t i = 0; i < count; i++) {
    uint8_t raw[4];
    if (p2_rx(raw, 4)) return;
    p2_region_t r = region_decode(raw);
    if (!region_valid(r)) bad = 1;
    p2_pool[p2_pool_used + i] = r;
    total += region_size(r);
  }
  if (bad) {
    p2_reply(op, seq, P2_BAD_ADDRESS);
    return;
  }

  p2_sets[id].start = p2_pool_used;
  p2_sets[id].count = count;
  p2_sets[id].refs = 0;
  p2_sets[id].total = total;
  p2_pool_used += count;

  if (p2_tx_header(op, seq, P2_OK, 2)) return;
  uint8_t t[2] = { total & 0xFF, total >> 8 };
  p2_tx(t, 2);
}

static void p2_set_free(uint8_t id) {
  struct p2_set *set = &p2_sets[id];
  uint16_t start = set->start;
  uint8_t count = set->count;
  // compact the pool
  memmove(&p2_pool[start], &p2_pool[start + count], (p2_pool_used - start - count) * sizeof(p2_region_t));
  p2_pool_used -= count;
  for (uint8_t i = 0; i < P2_MAX_SETS; i++) {
    if (p2_sets[i].count && p2_sets[i].start > start) p2_sets[i].start -= count;
  }
  set->count = 0;
  set->total = 0;
  set->refs = 0;
}

static void op_set_free(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t id;
  if (p2_rx_fixed(op, seq, len, &id, 1)) return;
  if (id >= P2_MAX_SETS)     { p2_reply(op, seq, P2_ID_RANGE); return; }
  if (!p2_sets[id].count)    { p2_reply(op, seq, P2_ID_NOT_FOUND); return; }
  if (p2_sets[id].refs)      { p2_reply(op, seq, P2_SET_IN_USE); return; }
  p2_set_free(id);
  p2_reply(op, seq, P2_OK);
}

static void op_set_clear(uint8_t op, uint8_t seq, uint16_t len) {
  if (len) {
    p2_fail(op, seq, len, P2_BAD_LENGTH);
    return;
  }
  for (uint8_t i = 0; i < P2_MAX_SETS; i++) {
    if (p2_sets[i].count && p2_sets[i].refs) {
      p2_reply(op, seq, P2_SET_IN_USE);
      return;
    }
  }
  memset(p2_sets, 0, sizeof(p2_sets));
  p2_pool_used = 0;
  p2_reply(op, seq, P2_OK);
}

static void op_read_set(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t id;
  if (p2_rx_fixed(op, seq, len, &id, 1)) return;
  if (id >= P2_MAX_SETS)  { p2_reply(op, seq, P2_ID_RANGE); return; }
  if (!p2_sets[id].count) { p2_reply(op, seq, P2_ID_NOT_FOUND); return; }
  struct p2_set *set = &p2_sets[id];
  if (p2_tx_header(op, seq, P2_OK, set->total)) return;
  p2_tx_regions(&p2_pool[set->start], set->count);
}

static void op_read_inline(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t count = op & 0x0F;
  uint8_t raw[4 * 15];
  p2_region_t regions[15];
  uint32_t total = 0;
  uint8_t bad = 0;

  if (p2_rx_fixed(op, seq, len, raw, 4 * count)) return;
  for (uint8_t i = 0; i < count; i++) {
    regions[i] = region_decode(&raw[4 * i]);
    if (!region_valid(regions[i])) bad = 1;
    total += region_size(regions[i]);
  }
  if (bad) {
    p2_reply(op, seq, P2_BAD_ADDRESS);
    return;
  }
  if (p2_tx_header(op, seq, P2_OK, total)) return;
  p2_tx_regions(regions, count);
}

static void op_write_set(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t id;
  if (len < 1) {
    p2_fail(op, seq, len, P2_BAD_LENGTH);
    return;
  }
  if (p2_rx(&id, 1)) return;
  uint16_t remaining = len - 1;
  if (id >= P2_MAX_SETS)              { p2_fail(op, seq, remaining, P2_ID_RANGE); return; }
  if (!p2_sets[id].count)             { p2_fail(op, seq, remaining, P2_ID_NOT_FOUND); return; }
  if (remaining != p2_sets[id].total) { p2_fail(op, seq, remaining, P2_BAD_LENGTH); return; }

  struct p2_set *set = &p2_sets[id];
  for (uint8_t i = 0; i < set->count; i++) {
    p2_region_t r = p2_pool[set->start + i];
    if (p2_rx_region_write(region_addr(r), region_size(r))) return;
  }
  p2_reply(op, seq, P2_OK);
}

/* inline writes are applied as they arrive; a malformed request may leave
   the regions before the bad one written */
static void op_write_inline(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t count = op & 0x0F;
  uint32_t remaining = len;

  for (uint8_t i = 0; i < count; i++) {
    uint8_t raw[4];
    if (remaining < 4) { p2_fail(op, seq, remaining, P2_BAD_LENGTH); return; }
    if (p2_rx(raw, 4)) return;
    remaining -= 4;
    p2_region_t r = region_decode(raw);
    uint16_t size = region_size(r);
    if (remaining < size) { p2_fail(op, seq, remaining, P2_BAD_LENGTH); return; }
    if (!region_valid(r)) { p2_fail(op, seq, remaining, P2_BAD_ADDRESS); return; }
    if (p2_rx_region_write(region_addr(r), size)) return;
    remaining -= size;
  }
  if (remaining) {
    p2_fail(op, seq, remaining, P2_BAD_LENGTH);
    return;
  }
  p2_reply(op, seq, P2_OK);
}

/*****************************************************************************
 * CMD space
 *****************************************************************************/

static void op_cmd_read(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t p[4];
  if (p2_rx_fixed(op, seq, len, p, 4)) return;
  uint16_t addr = p[0] | ((uint16_t)p[1] << 8);
  uint16_t size = p[2] | ((uint16_t)p[3] << 8);
  if (size == 0) { p2_reply(op, seq, P2_BAD_ARGUMENT); return; }
  if (addr < P2_CMD_START || (uint32_t)addr + size > P2_CMD_END) {
    p2_reply(op, seq, P2_BAD_ADDRESS);
    return;
  }
  if (p2_tx_header(op, seq, P2_OK, size)) return;
  while (size) {
    uint16_t chunk = size < sizeof(p2_buf) ? size : sizeof(p2_buf);
    snescmd_readblock(p2_buf, addr, chunk);
    if (p2_tx(p2_buf, chunk)) return;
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
    p2_fail(op, seq, len, P2_BAD_LENGTH);
    return;
  }
  if (p2_rx(p, 2)) return;
  uint16_t addr = p[0] | ((uint16_t)p[1] << 8);
  uint16_t size = len - 2;
  if (addr < P2_CMD_START || (uint32_t)addr + size > P2_CMD_END) {
    p2_fail(op, seq, size, P2_BAD_ADDRESS);
    return;
  }

  int16_t exe = -1;
  while (size) {
    uint16_t chunk = size < sizeof(p2_buf) ? size : sizeof(p2_buf);
    if (p2_rx(p2_buf, chunk)) return;
    if (addr <= P2_CMD_EXE && P2_CMD_EXE < addr + chunk) {
      uint16_t at = P2_CMD_EXE - addr;
      exe = p2_buf[at];
      if (at) snescmd_writeblock(p2_buf, addr, at);
      if (at + 1 < chunk) snescmd_writeblock(p2_buf + at + 1, P2_CMD_EXE + 1, chunk - at - 1);
    } else {
      snescmd_writeblock(p2_buf, addr, chunk);
    }
    addr += chunk;
    size -= chunk;
  }
  if (exe >= 0) snescmd_writebyte((uint8_t)exe, P2_CMD_EXE);
  p2_reply(op, seq, P2_OK);
}

/*****************************************************************************
 * watchers
 *****************************************************************************/

static void op_watch_add(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t p[7];
  if (p2_rx_fixed(op, seq, len, p, 7)) return;
  uint8_t wid = p[0];
  uint32_t b_addr = (uint32_t)p[1] | ((uint32_t)p[2] << 8) | ((uint32_t)p[3] << 16);
  uint8_t k = p[4];
  uint8_t n = p[5];
  uint8_t set = p[6];

  if (wid >= P2_MAX_WATCHERS || set >= P2_MAX_SETS) { p2_reply(op, seq, P2_ID_RANGE); return; }
  if (p2_watchers[wid].used)                         { p2_reply(op, seq, P2_ID_IN_USE); return; }
  if (!p2_sets[set].count)                           { p2_reply(op, seq, P2_ID_NOT_FOUND); return; }
  if (k < 1 || k > 8 || (uint16_t)n >= (1u << k))    { p2_reply(op, seq, P2_BAD_ARGUMENT); return; }

  struct p2_watcher *w = &p2_watchers[wid];
  w->b_addr = b_addr;
  w->mask = (uint8_t)((1u << k) - 1);
  w->n = n;
  w->set = set;
  w->skipped = 0;
  // prime the edge detector: a match in progress does not fire
  w->prev = ((sram_readbyte(b_addr) & w->mask) == n);
  w->used = 1;
  p2_sets[set].refs++;
  p2_watcher_count++;
  p2_reply(op, seq, P2_OK);
}

static void p2_watch_remove(uint8_t wid) {
  struct p2_watcher *w = &p2_watchers[wid];
  p2_sets[w->set].refs--;
  w->used = 0;
  p2_watcher_count--;
}

static void op_watch_remove(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t wid;
  if (p2_rx_fixed(op, seq, len, &wid, 1)) return;
  if (wid >= P2_MAX_WATCHERS)  { p2_reply(op, seq, P2_ID_RANGE); return; }
  if (!p2_watchers[wid].used)  { p2_reply(op, seq, P2_ID_NOT_FOUND); return; }
  p2_watch_remove(wid);
  p2_reply(op, seq, P2_OK);
}

static void op_watch_clear(uint8_t op, uint8_t seq, uint16_t len) {
  if (len) {
    p2_fail(op, seq, len, P2_BAD_LENGTH);
    return;
  }
  for (uint8_t i = 0; i < P2_MAX_WATCHERS; i++) {
    if (p2_watchers[i].used) p2_watch_remove(i);
  }
  p2_reply(op, seq, P2_OK);
}

static void p2_watch_fire(uint8_t wid, uint8_t b) {
  struct p2_watcher *w = &p2_watchers[wid];
  struct p2_set *set = &p2_sets[w->set];

  // skip rather than block when the host is behind
  if (CDC_TxFree() < CDC_TxSize() / 2) {
    if (w->skipped < 255) w->skipped++;
    return;
  }
  if (p2_tx_header(P2_OP_WATCH_EVENT, p2_oob_seq++, P2_OK, 3 + set->total)) return;
  uint8_t p[3] = { wid, b, w->skipped };
  w->skipped = 0;
  if (p2_tx(p, 3)) return;
  p2_tx_regions(&p2_pool[set->start], set->count);
}

/* one evaluation pass over all watchers */
static void p2_watch_pass(void) {
  uint8_t b[P2_MAX_WATCHERS];
  uint8_t i, j;

  if (!p2_watcher_count) return;

  // read each distinct counter address once
  for (i = 0; i < P2_MAX_WATCHERS; i++) {
    if (!p2_watchers[i].used) continue;
    for (j = 0; j < i; j++) {
      if (p2_watchers[j].used && p2_watchers[j].b_addr == p2_watchers[i].b_addr) break;
    }
    b[i] = (j < i) ? b[j] : sram_readbyte(p2_watchers[i].b_addr);
  }

  for (i = 0; i < P2_MAX_WATCHERS && !p2_abort; i++) {
    struct p2_watcher *w = &p2_watchers[i];
    if (!w->used) continue;
    uint8_t match = ((b[i] & w->mask) == w->n);
    if (match && !w->prev) p2_watch_fire(i, b[i]);
    w->prev = match;
  }
}

/*****************************************************************************
 * request dispatch
 *****************************************************************************/

static void p2_dispatch(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t rop = op & ~P2_CHANNEL_OOB;

  if (seq != p2_expect_seq) {
    uint8_t expected = p2_expect_seq;
    p2_expect_seq = seq + 1;
    if (p2_skip(len)) return;
    p2_reply_u8(rop, seq, P2_BAD_SEQ, expected);
    return;
  }
  p2_expect_seq = seq + 1;

  if (!(op & P2_CHANNEL_OOB)) {
    switch (op) {
      case P2_OP_EXIT:         op_exit(op, seq, len); return;
      case P2_OP_HELLO:        op_hello(op, seq, len); return;
      case P2_OP_AUTOSAVE:     op_autosave(op, seq, len); return;
      case P2_OP_SYNC_SRAM:    op_sync_sram(op, seq, len); return;
      case P2_OP_SET_DEFINE:   op_set_define(op, seq, len); return;
      case P2_OP_SET_FREE:     op_set_free(op, seq, len); return;
      case P2_OP_SET_CLEAR:    op_set_clear(op, seq, len); return;
      case P2_OP_WATCH_ADD:    op_watch_add(op, seq, len); return;
      case P2_OP_WATCH_REMOVE: op_watch_remove(op, seq, len); return;
      case P2_OP_WATCH_CLEAR:  op_watch_clear(op, seq, len); return;
      case P2_OP_CMD_READ:     op_cmd_read(op, seq, len); return;
      case P2_OP_CMD_WRITE:    op_cmd_write(op, seq, len); return;
      default: break;
    }
    if ((op & 0xF0) == P2_OP_READ) {
      if (op == P2_OP_READ) op_read_set(op, seq, len);
      else op_read_inline(op, seq, len);
      return;
    }
    if ((op & 0xF0) == P2_OP_WRITE) {
      if (op == P2_OP_WRITE) op_write_set(op, seq, len);
      else op_write_inline(op, seq, len);
      return;
    }
  }
  p2_fail(rop, seq, len, P2_BAD_OPCODE);
}

/*****************************************************************************
 * interface
 *****************************************************************************/

void usbproto2_reset(void) {
  p2_active = 0;
  p2_abort = 0;
  p2_exit = 0;
  p2_expect_seq = 0;
  p2_oob_seq = 0;
  p2_pool_used = 0;
  p2_watcher_count = 0;
  memset(p2_sets, 0, sizeof(p2_sets));
  memset(p2_watchers, 0, sizeof(p2_watchers));
  cfg_set_autosave_override(-1);
}

void usbproto2_start(const uint8_t *nonce) {
  uint8_t n[4];
  memcpy(n, nonce, 4);
  usbproto2_reset();
  p2_active = 1;
  p2_busy = 1;
  p2_send_hello(0xFF, n);
  CDC_TxFlush();
  p2_busy = 0;
  if (p2_abort) usbint_request_reset();
}

int usbproto2_active(void) {
  return p2_active;
}

int usbproto2_busy(void) {
  return p2_busy;
}

void usbproto2_set_game_active(uint8_t active) {
  p2_game_active = active;
}

void usbproto2_service(void) {
  uint8_t hdr[4];

  if (!p2_active) return;
  p2_busy = 1;

  CDC_Poll();
  p2_watch_pass();
  for (int i = 0; i < P2_REQS_PER_SERVICE && !p2_abort && !p2_exit; i++) {
    if (CDC_RxAvail() < sizeof(hdr)) {
      CDC_Poll();
      if (CDC_RxAvail() < sizeof(hdr)) break;
    }
    CDC_RxRead(hdr, sizeof(hdr));
    p2_dispatch(hdr[0], hdr[1], hdr[2] | ((uint16_t)hdr[3] << 8));
    if (!p2_abort && !p2_exit) p2_watch_pass();
  }
  CDC_TxFlush();

  p2_busy = 0;
  // the reset itself is done by usbint_check_connect
  if (p2_abort || p2_exit) usbint_request_reset();
}
