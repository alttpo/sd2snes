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

   usbext.c: USB protocol extensions (README.USB-Extensions.md):
             filesystem opcodes $10-$13 ($10 is sd2snes+'s CRC), the EXT
             flag on GET/PUT/MV (sd2snes+'s FILEOFF on GET/PUT),
             SRAM control $14, watch sessions $15-$18.

   Commands are handled in main loop context, called from
   usbint_handler_cmd. Data phases of $15, $17 and PUT+EXT arrive in the
   USB IRQ (usbext_recv_data) while the main loop waits in
   usbint_ext_data, as legacy PUT data does. Records are sent from the main
   loop through send_buffer, as legacy responses are.
*/

#include <string.h>
#include "config.h"
#include "version.h"
#include "uart.h"
#include "memory.h"
#include "snes.h"
#include "msu1.h"
#include "fileops.h"
#include "cfg.h"
#include "led.h"
#include "timer.h"
#include "cdcuser.h"
#include "crc32.h"
#include "smc.h"
#include "usbinterface.h"
#include "usbext.h"

#define UX_VERSION        (1)
#define UX_MAX_WATCHERS   (16)
#define UX_MAX_REGIONS    (256)
#define UX_MAX_MULTI      (126)   /* regions per WATCH_GET / WATCH_PUT */
#define UX_MAX_MULTI_S    (14)    /* the same, in a 64-byte command */
#define UX_SHORT_CMD      (64)
#define UX_WATCHER_SIZE   (8)     /* a WATCH watcher entry */

/* INFO+EXT: the marker at bytes 16-23. A plain INFO has the current file
   name there, which starts with '/' or is empty. Records (tag u8, len u8,
   payload) follow in two areas, 24-251 and 388-511; tag 0 ends an area. */
#define UX_INFO_MARK      "USBA-EXT"
#define UX_INFO_MARK_AT   (16)
#define UX_INFO_AREA1     (24)
#define UX_INFO_AREA2     (388)
#define UX_TAG_CAPS         (0x01)  /* ext_caps, u64 */
#define UX_TAG_VERSION      (0x02)
#define UX_TAG_MAX_WATCHERS (0x03)
#define UX_TAG_MAX_REGIONS  (0x04)

/* ext_caps bits (README section 4.1); 0-4 are features sd2snes+ also has */
#define UX_CAP_CRC          (1u << 0)   /* $10 CRC */
#define UX_CAP_CRC_LENGTH   (1u << 1)   /* $10 CRC: length at 252 */
#define UX_CAP_CRC_KEY      (1u << 2)   /* $10 CRC: sd2snes+'s key mode (not here) */
#define UX_CAP_FILEOFF      (1u << 3)   /* GET/PUT+EXT: offset at 248 */
#define UX_CAP_FILELEN      (1u << 4)   /* GET+EXT: length is a maximum */
#define UX_CAP_MV           (1u << 5)   /* MV+EXT */
#define UX_CAP_STAT         (1u << 6)   /* $11 STAT */
#define UX_CAP_STAT_VOLUME  (1u << 7)   /* $11 STAT+EXT */
#define UX_CAP_TRUNCATE     (1u << 8)   /* $12 TRUNCATE */
#define UX_CAP_SETINFO      (1u << 9)   /* $13 SETINFO */
#define UX_CAP_SRAM         (1u << 10)  /* $14 SRAM */
#define UX_CAP_WATCH        (1u << 11)  /* $15-$18 */
#define UX_CAP_BREAK        (1u << 12)  /* BREAK resets command state */
#define UX_CAPS (UX_CAP_CRC | UX_CAP_CRC_LENGTH | UX_CAP_FILEOFF | UX_CAP_FILELEN \
               | UX_CAP_MV | UX_CAP_STAT | UX_CAP_STAT_VOLUME | UX_CAP_TRUNCATE \
               | UX_CAP_SETINFO | UX_CAP_SRAM | UX_CAP_WATCH | UX_CAP_BREAK)

/* $10 CRC, as sd2snes+ defines it (its filecrc.h) */
#define UX_CRC_MAX        (16)    /* paths per command */
#define UX_CRC_BUDGET_MS  (100)   /* reading per command */
#define UX_CRC_OK         (0)     /* entry status: size and CRC-32 */
#define UX_CRC_NOFILE     (1)     /* not opened: missing, a folder, a relative path */
#define UX_CRC_READERR    (2)     /* a read failed, or the resume offset is past the end */

#define UX_OK             (0x00)
#define UX_BAD_ARGUMENT   (0x80)
#define UX_NOT_AVAILABLE  (0x81)
#define UX_BUSY           (0x82)
#define UX_REJECTED       (0x83)

#define UX_REC_EVENT      (0x01)
#define UX_REC_END        (0x02)
#define UX_REC_GET        (0x03)
#define UX_REC_PUT        (0x04)
#define UX_REC_REJECTED   (0x05)

/* the session ends if the host does not read a record for this long */
#define UX_STALL_MS       (1000)
/* the host is behind if a block handed to the IN endpoint is still not
   sent this long after */
#define UX_BEHIND_MS      (2)
/* watchers sharing a b_addr share one read of b per pass; b is read again
   once this long has passed since that read */
#define UX_REREAD_MS      (16)

/* legacy opcodes, spaces and flags (usbinterface.c) */
#define OP_GET            (0x00)
#define OP_PUT            (0x01)
#define OP_MV             (0x07)
#define OP_INFO           (0x0B)
#define SPACE_FILE        (0)
#define SPACE_SNES        (1)
#define SPACE_CMD         (3)
#define FLAG_64BDATA      (0x80)

/* receive targets of a data phase */
#define RX_NONE           (0)
#define RX_WATCH          (1)
#define RX_PUT            (2)
#define RX_FILE           (3)

extern volatile unsigned char cmd_buffer[USB_BLOCK_SIZE];
extern volatile unsigned char send_buffer[2][USB_BLOCK_SIZE];
extern volatile uint8_t send_buffer_index;
extern snes_romprops_t romprops;

struct ux_watcher {
  uint32_t b_addr;
  uint8_t  b_space;  /* SPACE_SNES or SPACE_CMD */
  uint8_t  r_space;  /* the regions' space */
  uint32_t total;    /* bytes of region data in an event */
  uint16_t first;    /* index of the first region in ux_reg */
  uint8_t  count;
  uint8_t  mask;     /* 2^k - 1 */
  uint8_t  n;
  uint8_t  last;     /* b at the last evaluation */
  uint8_t  skipped;
};

/* AHB RAM is not zeroed at startup: everything is set before use */
static struct ux_watcher ux_w[UX_MAX_WATCHERS] IN_AHBRAM;
/* regions of the session: size u8 << 24 | addr u24, as sent (size 0 = 256) */
static uint32_t ux_reg[UX_MAX_REGIONS] IN_AHBRAM;

static volatile uint8_t ux_active = 0;
static volatile uint8_t ux_closed = 0;
static uint8_t  ux_nw;
static uint16_t ux_B;      /* record padding; 1 = packed */

/* data phase state, shared with the USB IRQ */
static volatile uint8_t ux_rx = RX_NONE;
static uint8_t  ux_rx_ok;
static uint32_t ux_rx_pos;
static uint8_t  ux_rx_space;
static uint8_t  ux_rx_count;
static uint8_t  ux_rx_idx;
static uint16_t ux_rx_off;
static FIL     *ux_rx_fh;

/* record writer */
static uint16_t ux_tx_fill;
static uint8_t  ux_tx_err;
static uint8_t  ux_tx_hold;  /* records share blocks until tx_push */
static uint32_t ux_tx_last;

#define CMD ((const uint8_t *)cmd_buffer)
#define TXBUF ((uint8_t *)send_buffer[send_buffer_index])

/*****************************************************************************
 * helpers
 *****************************************************************************/

static uint32_t get_be(const uint8_t *p, int n) {
  uint32_t v = 0;
  while (n--) v = (v << 8) | *p++;
  return v;
}

static void put_be(uint8_t *p, uint32_t v, int n) {
  while (n--) {
    p[n] = v;
    v >>= 8;
  }
}

static inline uint32_t reg_size(uint32_t r) {
  uint32_t s = r >> 24;
  return s ? s : 256;
}

static inline uint32_t reg_addr(uint32_t r) {
  return r & 0xFFFFFF;
}

static int reg_valid(uint32_t r, uint8_t space) {
  uint32_t end = reg_addr(r) + reg_size(r);
  if (space == SPACE_SNES) return end <= 0x1000000;
  if (space == SPACE_CMD) return end <= 0x10000;
  return 0;
}

/* a free-running clock in SysTick counts (wraps): the 10 ms tick count
   plus the position within the current tick. Compare times only through
   ux_since, which is signed: a reading can still come out slightly early. */
static uint32_t ux_clock(void) {
  tick_t t;
  uint32_t v, pend;
  do {
    t = getticks();
    v = SysTick->VAL;
    pend = SCB->ICSR & SCB_ICSR_PENDSTSET_Msk;
  } while (t != getticks());
  // the counter reloaded, but the tick interrupt has not counted it yet
  if (pend && v > SysTick->LOAD / 2) t++;
  return (uint32_t)t * (SysTick->LOAD + 1) + (SysTick->LOAD - v);
}

static uint32_t ux_ms(uint32_t ms) {
  return (SysTick->LOAD + 1) / 10 * ms;
}

/* whether at least ms have passed since t */
static int ux_since(uint32_t t, uint32_t ms) {
  return (int32_t)(ux_clock() - t) >= (int32_t)ux_ms(ms);
}

/* whether a game (not the menu) is running */
static int ux_game(void) {
  return strcmp(current_filename, MENU_FILENAME) != 0;
}

/* a path at off, NUL-terminated within max bytes */
static const TCHAR *ux_path(int off, int max) {
  const uint8_t *p = CMD + off;
  return memchr(p, 0, max) ? (const TCHAR *)p : NULL;
}

static void info_init(FILINFO *fi) {
  fi->lfname = NULL;
  fi->lfsize = 0;
}

/*****************************************************************************
 * responses and records
 *****************************************************************************/

static uint8_t *rsp_begin(void) {
  uint8_t *b = TXBUF;
  memset(b, 0, USB_BLOCK_SIZE);
  b[0] = 'U'; b[1] = 'S'; b[2] = 'B'; b[3] = 'A';
  b[4] = 0x0F;
  return b;
}

static void rsp_send(uint8_t *b, uint8_t status) {
  b[5] = status;
  usbint_send_block(USB_BLOCK_SIZE);
}

/* end the session without an end record (stall, port closed) */
static void ux_drop(void) {
  ux_active = 0;
  ux_tx_hold = 0;
  ux_tx_fill = 0;
}

/* Start sending a block, if the IN endpoint is free. Returns 0 if not.
   cdcuser.c marks the endpoint free once the last packet is written, not
   sent, and its readiness check looks at another endpoint. An IN interrupt
   left over from the previous block (often its ZLP) still runs after
   CDC_block_send has written the new block's first packet, and writes the
   next one. So start only once both buffers of the LPC bulk IN endpoint are
   empty, and check with the IRQ off: the leftover interrupt then has a
   buffer for its packet. */
#ifndef CONFIG_MK3_STM32
#include "usbhw.h"
#include "usbreg.h"
extern void WrCmd(uint32_t cmd);
extern uint32_t RdCmdDat(uint32_t cmd);
#define UX_IN_EP_PHY      (5)       /* logical IN 2 */
#define UX_EP_B1_FULL     (0x20)
#define UX_EP_B2_FULL     (0x40)
static int tx_start(uint8_t *buf, uint16_t len) {
  int ok = 0;
  USB_DisableIRQ();
  if (!CDC_BulkIn_occupied()) {
    WrCmd(CMD_SEL_EP(UX_IN_EP_PHY));
    uint32_t st = RdCmdDat(DAT_SEL_EP(UX_IN_EP_PHY));
    // CDC_block_send enables the IRQ again once the first packet is written
    if (!(st & (UX_EP_B1_FULL | UX_EP_B2_FULL))) ok = CDC_block_send(buf, len) != (uint32_t)-1;
  }
  USB_EnableIRQ();
  return ok;
}
#else
static int tx_start(uint8_t *buf, uint16_t len) {
  return CDC_block_send(buf, len) != (uint32_t)-1;
}
#endif

static void tx_flush(uint16_t len) {
  if (ux_tx_err) return;
  uint32_t t0 = ux_clock();
  while (!tx_start(TXBUF, len)) {
    usbint_check_connect();
    if (!ux_active || ux_since(t0, UX_STALL_MS)) {
      ux_tx_err = 1;
      ux_drop();
      return;
    }
  }
  ux_tx_last = ux_clock();
  send_buffer_index = (send_buffer_index + 1) & 1;
  ux_tx_fill = 0;
}

/* A record starts where the previous one ended (on a B-byte boundary in
   a padded session), so a packed record's header can cross into the next
   block. */
static void tx_begin(uint8_t tag, uint8_t a, uint8_t b, uint8_t c) {
  uint8_t h[4] = { tag, a, b, c };
  if (ux_tx_err) {
    ux_tx_err = 0;
    ux_tx_fill = 0;
  }
  for (int i = 0; i < 4 && !ux_tx_err; i++) {
    TXBUF[ux_tx_fill++] = h[i];
    if (ux_tx_fill == USB_BLOCK_SIZE) tx_flush(USB_BLOCK_SIZE);
  }
}

/* append size bytes of memory, read straight into the block buffer */
static void tx_mem(uint8_t space, uint32_t addr, uint32_t size) {
  while (size && !ux_tx_err) {
    uint32_t n = USB_BLOCK_SIZE - ux_tx_fill;
    if (n > size) n = size;
    if (space == SPACE_CMD) snescmd_readblock(TXBUF + ux_tx_fill, addr, n);
    else sram_readblock(TXBUF + ux_tx_fill, addr, n);
    ux_tx_fill += n;
    addr += n;
    size -= n;
    if (ux_tx_fill == USB_BLOCK_SIZE) tx_flush(USB_BLOCK_SIZE);
  }
}

/* send what the block holds */
static void tx_push(void) {
  if (!ux_tx_err && ux_tx_fill) tx_flush(ux_tx_fill);
}

/* Pad to a multiple of B (packed records: no padding). Send the rest now,
   or, while records are held, when the block fills or at tx_push: a small
   block for each record's tail leaves the IN endpoint idle while the next
   record is read, which cost about a quarter of the throughput with many
   watchers. */
static void tx_end(void) {
  if (ux_tx_err || !ux_tx_fill) return;
  uint16_t len = (ux_tx_fill + ux_B - 1) / ux_B * ux_B;
  memset(TXBUF + ux_tx_fill, 0, len - ux_tx_fill);
  ux_tx_fill = len;
  if (!ux_tx_hold || len == USB_BLOCK_SIZE) tx_flush(len);
}

static void tx_record(uint8_t tag, uint8_t a, uint8_t b) {
  tx_begin(tag, a, b, 0);
  tx_end();
}

/*****************************************************************************
 * data phases (USB IRQ)
 *****************************************************************************/

/* a $16-$18 command with EXT comes in a 64-byte block */
static int cmd_short(const volatile uint8_t *c) {
  return c[4] >= USBEXT_OP_WATCH_GET && c[4] <= USBEXT_OP_WATCH_END && (c[6] & USBEXT_FLAG_EXT);
}

static uint32_t cmd_len(const volatile uint8_t *c) {
  return cmd_short(c) ? UX_SHORT_CMD : USB_BLOCK_SIZE;
}

static uint32_t multi_max(const volatile uint8_t *c) {
  return cmd_short(c) ? UX_MAX_MULTI_S : UX_MAX_MULTI;
}

/* bytes of a WATCH command past its first block */
static uint32_t watch_data_len(const volatile uint8_t *c) {
  uint32_t len = 10 + UX_WATCHER_SIZE * (uint32_t)c[7] + 4 * (((uint32_t)c[8] << 8) | c[9]);
  return len > USB_BLOCK_SIZE ? len - USB_BLOCK_SIZE : 0;
}

/* bytes of WATCH_PUT data past the command block (0 if count is invalid) */
static uint32_t put_data_len(const volatile uint8_t *c) {
  uint32_t count = c[7], total = 0;
  if (!count || count > multi_max(c)) return 0;
  for (uint32_t i = 0; i < count; i++) total += c[8 + 4 * i] ? c[8 + 4 * i] : 256;
  uint32_t avail = cmd_len(c) - 8 - 4 * count;
  return total > avail ? total - avail : 0;
}

int usbext_cmd_size(const volatile uint8_t *c) {
  return cmd_short(c) ? UX_SHORT_CMD : 0;
}

int usbext_recv_cmd(const volatile uint8_t *c) {
  uint8_t op = c[4];
  if (ux_active) return op == USBEXT_OP_WATCH_PUT && put_data_len(c);
  if (op == USBEXT_OP_WATCH) return watch_data_len(c) != 0;
  if (op == OP_PUT && c[5] == SPACE_FILE && (c[6] & USBEXT_FLAG_EXT))
    return (c[252] | c[253] | c[254] | c[255]) != 0;
  if (op >= USBEXT_OP_CRC && op <= USBEXT_OP_WATCH_END) return 0;
  return -1;
}

int usbext_recv_owned(void) {
  return ux_rx != RX_NONE;
}

/* write WATCH_PUT data at the region cursor */
static void put_bytes(const uint8_t *p, uint32_t n) {
  while (n && ux_rx_idx < ux_rx_count) {
    const uint8_t *e = CMD + 8 + 4 * ux_rx_idx;
    uint32_t size = e[0] ? e[0] : 256;
    uint32_t addr = get_be(e + 1, 3) + ux_rx_off;
    uint32_t k = size - ux_rx_off;
    if (k > n) k = n;
    if (ux_rx_ok) {
      if (ux_rx_space == SPACE_CMD) snescmd_writeblock((void *)p, addr, k);
      else sram_writeblock((void *)p, addr, k);
    }
    p += k;
    n -= k;
    ux_rx_off += k;
    if (ux_rx_off == size) {
      ux_rx_idx++;
      ux_rx_off = 0;
    }
  }
}

void usbext_recv_data(const uint8_t *buf, uint32_t n) {
  switch (ux_rx) {
  case RX_WATCH:
    // region entries, as bytes; decoded once all are in
    if (ux_rx_ok) {
      uint32_t room = sizeof(ux_reg) - ux_rx_pos;
      memcpy((uint8_t *)ux_reg + ux_rx_pos, buf, n < room ? n : room);
    }
    ux_rx_pos += n;
    break;
  case RX_PUT:
    put_bytes(buf, n);
    break;
  case RX_FILE:
    if (ux_rx_ok) {
      UINT bw = 0;
      if (f_write(ux_rx_fh, buf, n, &bw) != FR_OK || bw != n) ux_rx_ok = 0;
    }
    break;
  }
}

/* run a data phase of len bytes into usbext_recv_data */
static void rx_run(uint8_t target, uint32_t len) {
  if (!len) return;
  ux_rx = target;
  usbint_ext_data(len);
  ux_rx = RX_NONE;
}

/*****************************************************************************
 * filesystem: $10-$13 and the EXT flag
 *****************************************************************************/

static void op_stat(void) {
  FILINFO fi;
  DWORD nfree;
  FATFS *fs;
  uint8_t *r = rsp_begin();
  const TCHAR *path = ux_path(256, 256);
  FRESULT res = FR_OK;

  if (!path) {
    rsp_send(r, UX_BAD_ARGUMENT);
    return;
  }
  info_init(&fi);
  if (!path[0] || (path[0] == '/' && !path[1])) {
    // FatFs has no entry for the root folder
    fi.fsize = 0;
    fi.fdate = 0;
    fi.ftime = 0;
    fi.fattrib = AM_DIR;
  } else {
    res = f_stat(path, &fi);
  }
  if (res == FR_OK && (CMD[6] & USBEXT_FLAG_EXT)) {
    res = f_getfree("", &nfree, &fs);
    if (res == FR_OK) {
      put_be(r + 16, (uint32_t)fs->csize * _MAX_SS, 4);
      put_be(r + 20, fs->n_fatent - 2, 4);
      put_be(r + 24, nfree, 4);
    }
  }
  if (res == FR_OK) {
    put_be(r + 6, fi.fsize, 4);
    put_be(r + 10, fi.fdate, 2);
    put_be(r + 12, fi.ftime, 2);
    r[14] = fi.fattrib;
  } else {
    memset(r + 6, 0, 22);
  }
  rsp_send(r, res);
}

/* $10 CRC: sizes and CRC-32s of up to 16 files, about 100 ms of reading per
   command; what is left is the host's next command. The layout is sd2snes+'s
   (filecrc.h there); this firmware has no key mode (command byte 16 is not
   read, entries' byte 1 stays 0). Bytes 252-255, a length for the first path
   (0 = to its end), are this firmware's addition, under ext_caps bit 0. */
static void op_crc(FIL *fh) {
  uint8_t *r = rsp_begin();
  uint32_t t0 = ux_clock();
  uint32_t off = get_be(CMD + 8, 4);
  uint32_t crc = off ? get_be(CMD + 12, 4) : crc32_init();
  uint32_t length = get_be(CMD + 252, 4);
  const char *p = (const char *)CMD + 256, *end = (const char *)CMD + 512;
  int n = 0, reads = 0;

  while (n < UX_CRC_MAX) {
    const char *z = memchr(p, 0, end - p);
    if (!z || z == p) break;
    // the budget, before a path is opened (a search of a large folder costs time too)
    if (n && ux_since(t0, UX_CRC_BUDGET_MS)) break;
    uint8_t *e = r + 16 + 12 * n;
    uint8_t st = UX_CRC_NOFILE;
    if (*p == '/' && f_open(fh, p, FA_READ) == FR_OK) {
      uint32_t size = fh->fsize, stop = size;
      if (!n && length && length < size - off) stop = off + length;
      st = off > size || (off && f_lseek(fh, off) != FR_OK) ? UX_CRC_READERR : UX_CRC_OK;
      while (st == UX_CRC_OK && off < stop) {
        // the budget, after the first read: this file goes on in the next command
        if (reads && ux_since(t0, UX_CRC_BUDGET_MS)) {
          r[7] = 1;
          put_be(r + 8, off, 4);
          put_be(r + 12, crc, 4);
          break;
        }
        UINT want = stop - off < sizeof(file_buf) ? (UINT)(stop - off) : sizeof(file_buf), got = 0;
        if (f_read(fh, file_buf, want, &got) != FR_OK || got != want) st = UX_CRC_READERR;
        for (UINT i = 0; i < got; i++) crc = crc32_update(crc, file_buf[i]);
        off += got;
        reads++;
      }
      f_close(fh);
      if (r[7]) break;
      if (st == UX_CRC_OK) {
        put_be(e + 4, size, 4);
        put_be(e + 8, crc32_finalize(crc), 4);
      }
    }
    e[0] = st;
    n++;
    p = z + 1;
    // a resume offset and a length are the first path's alone
    off = 0;
    crc = crc32_init();
  }
  r[6] = n;
  rsp_send(r, UX_OK);
}

static void op_truncate(FIL *fh) {
  const TCHAR *path = ux_path(256, 256);
  uint32_t size = get_be(CMD + 252, 4);
  uint8_t status;
  FRESULT res;

  if (!path) {
    status = UX_BAD_ARGUMENT;
  } else if ((res = f_open(fh, path, FA_WRITE)) != FR_OK) {
    status = res;
  } else {
    if (size > fh->fsize) {
      status = UX_BAD_ARGUMENT;
    } else {
      res = f_lseek(fh, size);
      if (res == FR_OK) res = f_truncate(fh);
      status = res;
    }
    res = f_close(fh);
    if (status == UX_OK) status = res;
  }
  rsp_send(rsp_begin(), status);
}

static void op_setinfo(void) {
  FILINFO fi;
  const TCHAR *path = ux_path(256, 256);
  uint8_t flags = CMD[8], attr = CMD[13], mask = CMD[14];
  FRESULT res = FR_OK;

  if (!path || (flags & ~0x03) || (mask & ~(AM_RDO | AM_HID | AM_SYS | AM_ARC))) {
    rsp_send(rsp_begin(), UX_BAD_ARGUMENT);
    return;
  }
  info_init(&fi);
  // nothing to change: the entry must still exist
  if (!flags) res = f_stat(path, &fi);
  if (res == FR_OK && (flags & 0x02)) res = f_chmod(path, attr, mask);
  if (res == FR_OK && (flags & 0x01)) {
    fi.fdate = get_be(CMD + 9, 2);
    fi.ftime = get_be(CMD + 11, 2);
    res = f_utime(path, &fi);
  }
  rsp_send(rsp_begin(), res);
}

/* GET+EXT: set up the legacy GET data phase at an offset */
static int op_get_ext(FIL *fh, struct usbext_xfer *x) {
  const TCHAR *path = ux_path(256, 256);
  uint32_t offset = get_be(CMD + USBEXT_FILEOFF_AT, 4);
  uint32_t length = get_be(CMD + 252, 4);
  uint32_t n = 0;
  uint8_t status;
  FRESULT res;

  if (!path) {
    status = UX_BAD_ARGUMENT;
  } else if ((res = f_open(fh, path, FA_READ)) != FR_OK) {
    status = res;
  } else if (offset > fh->fsize) {
    status = FR_INVALID_PARAMETER;   /* as sd2snes+ */
  } else {
    status = UX_OK;
    n = fh->fsize - offset;
    if (length && length < n) n = length;
  }
  if (status != UX_OK || !n) {
    // no data phase
    f_close(fh);
    rsp_send(rsp_begin(), status);
    return USBEXT_DONE;
  }
  x->offset = offset;
  x->size = n;
  x->status = UX_OK;
  return USBEXT_CONT;
}

/* PUT+EXT: response, then the data phase, written at the offset */
static void op_put_ext(FIL *fh) {
  FILINFO fi;
  const TCHAR *path = ux_path(256, 256);
  uint32_t offset = get_be(CMD + USBEXT_FILEOFF_AT, 4);
  uint32_t size = get_be(CMD + 252, 4);
  uint8_t status = UX_OK;
  FRESULT res;
  uint8_t *r;

  info_init(&fi);
  if (!path) {
    status = UX_BAD_ARGUMENT;
  } else {
    res = f_stat(path, &fi);
    if (res == FR_NO_FILE) {
      fi.fsize = 0;
      res = FR_OK;
    } else if (res == FR_OK && (fi.fattrib & AM_DIR)) {
      res = FR_DENIED;
    }
    if (res != FR_OK) status = res;
    else if (offset > fi.fsize) status = FR_INVALID_PARAMETER;   /* as sd2snes+ */
    else if ((res = f_open(fh, path, FA_WRITE | FA_OPEN_ALWAYS)) != FR_OK) status = res;
    else if ((res = f_lseek(fh, offset)) != FR_OK) {
      status = res;
      f_close(fh);
    }
  }
  r = rsp_begin();
  put_be(r + 252, size, 4);
  rsp_send(r, status);

  ux_rx_ok = status == UX_OK;
  ux_rx_fh = fh;
  rx_run(RX_FILE, size);
  if (status == UX_OK) f_close(fh);
}

/* whether a and b name the same file entry */
static int same_file(FIL *fh, const TCHAR *a, const TCHAR *b) {
  DWORD sect;
  BYTE *ptr;
  if (f_open(fh, a, FA_READ) != FR_OK) return 0;
  sect = fh->dir_sect;
  ptr = fh->dir_ptr;
  f_close(fh);
  if (f_open(fh, b, FA_READ) != FR_OK) return 0;
  int same = fh->dir_sect == sect && fh->dir_ptr == ptr;
  f_close(fh);
  return same;
}

static void op_mv_ext(FIL *fh) {
  FILINFO fi;
  const TCHAR *dst = ux_path(8, 244);
  const TCHAR *src = ux_path(256, 256);
  uint8_t flags = CMD[7];
  FRESULT res;

  if (!dst || !src || (flags & ~0x01)) {
    rsp_send(rsp_begin(), UX_BAD_ARGUMENT);
    return;
  }
  info_init(&fi);
  res = f_stat(src, &fi);
  if (res == FR_OK && (flags & 0x01)) {
    // replace: the source must exist before the destination goes
    FRESULT d = f_stat(dst, &fi);
    if (d == FR_NO_FILE) d = FR_OK;
    else if (d == FR_OK) {
      if (fi.fattrib & AM_DIR) d = FR_EXIST;
      else if (fi.fattrib & AM_RDO) d = FR_DENIED;
      else if (!same_file(fh, src, dst)) d = f_unlink(dst);
    }
    res = d;
  }
  if (res == FR_OK) res = f_rename(src, dst);
  rsp_send(rsp_begin(), res);
}

/*****************************************************************************
 * $14 SRAM control
 *****************************************************************************/

static void op_sram(void) {
  uint8_t mode = CMD[7];
  uint8_t status = UX_OK;
  uint8_t *r;

  if (mode > 3) {
    status = UX_BAD_ARGUMENT;
  } else if (mode < 3) {
    cfg_set_autosave_override(mode == 2 ? -1 : (int8_t)mode);
  } else if (!ux_game() || !romprops.sramsize_bytes) {
    status = UX_NOT_AVAILABLE;
  } else if (romprops.has_msu1 && !is_msu_free_to_save()) {
    status = UX_BUSY;
  } else {
    writeled(1);
    save_srm(file_lfn, romprops.ramsize_bytes, SRAM_SAVE_ADDR);
    writeled(0);
    if (file_res) status = file_res;
    else autosave_mark_saved();
  }
  r = rsp_begin();
  r[6] = (cfg_is_autosave_enabled() ? 0x01 : 0) | (cfg_get_autosave_override() >= 0 ? 0x02 : 0);
  rsp_send(r, status);
}

/*****************************************************************************
 * watch sessions
 *****************************************************************************/

/* a watcher's b, from its space */
static uint8_t ux_read_b(const struct ux_watcher *w) {
  if (w->b_space == SPACE_CMD) return snescmd_readbyte(w->b_addr);
  return sram_readbyte(w->b_addr);
}

static void op_watch(void) {
  uint32_t W = CMD[7];
  uint32_t N = get_be(CMD + 8, 2);
  uint32_t head = 10 + UX_WATCHER_SIZE * W;
  uint8_t status = UX_OK;
  uint32_t i;

  if (CMD[5] != SPACE_SNES || W > UX_MAX_WATCHERS || N > UX_MAX_REGIONS) status = UX_BAD_ARGUMENT;
  ux_rx_ok = status == UX_OK;
  ux_rx_pos = 0;
  if (ux_rx_ok) {
    // the entries in the command block
    uint32_t end = head + 4 * N;
    if (end > USB_BLOCK_SIZE) end = USB_BLOCK_SIZE;
    if (end > head) {
      memcpy(ux_reg, CMD + head, end - head);
      ux_rx_pos = end - head;
    }
  }
  rx_run(RX_WATCH, watch_data_len(cmd_buffer));
  if (ux_closed) return;

  if (status == UX_OK) {
    uint32_t sum = 0;
    for (i = 0; i < N; i++) {
      const uint8_t *p = (const uint8_t *)&ux_reg[i];
      ux_reg[i] = get_be(p, 4);
    }
    // entry: b_space, b_addr u24, k, n, r_space, R
    for (i = 0; i < W; i++) {
      const uint8_t *e = CMD + 10 + UX_WATCHER_SIZE * i;
      struct ux_watcher *w = &ux_w[i];
      uint8_t k = e[4];
      w->b_space = e[0];
      w->b_addr = get_be(e + 1, 3);
      w->mask = k >= 8 ? 0xFF : (1 << k) - 1;
      w->n = e[5];
      w->r_space = e[6];
      w->count = e[7];
      w->first = sum;
      w->skipped = 0;
      w->total = 0;
      if (k > 8 || (w->n & ~w->mask)) status = UX_BAD_ARGUMENT;
      // a byte is a region of size 1
      if (!reg_valid(1u << 24 | w->b_addr, w->b_space)) status = UX_BAD_ARGUMENT;
      if (w->r_space != SPACE_SNES && w->r_space != SPACE_CMD) status = UX_BAD_ARGUMENT;
      sum += w->count;
      if (sum <= N) {
        for (uint32_t j = 0; j < w->count; j++) {
          uint32_t r = ux_reg[w->first + j];
          if (!reg_valid(r, w->r_space)) status = UX_BAD_ARGUMENT;
          w->total += reg_size(r);
        }
      }
    }
    if (sum != N) status = UX_BAD_ARGUMENT;
  }

  rsp_send(rsp_begin(), status);
  if (status != UX_OK) return;

  ux_nw = W;
  ux_B = (CMD[6] & USBEXT_FLAG_EXT) ? 1 : (CMD[6] & FLAG_64BDATA) ? 64 : USB_BLOCK_SIZE;
  for (i = 0; i < W; i++) ux_w[i].last = ux_read_b(&ux_w[i]);
  ux_tx_last = ux_clock();
  ux_tx_fill = 0;
  ux_tx_err = 0;
  ux_tx_hold = 0;
  ux_active = 1;
}

/* check a WATCH_GET / WATCH_PUT command's regions */
static uint8_t multi_check(void) {
  uint8_t count = CMD[7], space = CMD[5];
  if (!count || count > multi_max(cmd_buffer) || (space != SPACE_SNES && space != SPACE_CMD)) return UX_BAD_ARGUMENT;
  for (uint8_t i = 0; i < count; i++) {
    if (!reg_valid(get_be(CMD + 8 + 4 * i, 4), space)) return UX_BAD_ARGUMENT;
  }
  return UX_OK;
}

static void op_watch_get(void) {
  uint8_t status = multi_check();
  tx_begin(UX_REC_GET, status, 0, 0);
  if (status == UX_OK) {
    for (uint8_t i = 0; i < CMD[7]; i++) {
      uint32_t r = get_be(CMD + 8 + 4 * i, 4);
      tx_mem(CMD[5], reg_addr(r), reg_size(r));
    }
  }
  tx_end();
}

static void op_watch_put(void) {
  uint8_t status = multi_check();
  uint32_t count = CMD[7];
  ux_rx_ok = status == UX_OK;
  ux_rx_space = CMD[5];
  ux_rx_count = ux_rx_ok ? count : 0;
  ux_rx_idx = 0;
  ux_rx_off = 0;
  if (ux_rx_ok) put_bytes(CMD + 8 + 4 * count, cmd_len(cmd_buffer) - 8 - 4 * count);
  rx_run(RX_PUT, put_data_len(cmd_buffer));
  if (ux_closed) return;
  tx_record(UX_REC_PUT, status, 0);
}

static void ux_skip_add(struct ux_watcher *w, uint32_t n) {
  uint32_t s = w->skipped + n;
  w->skipped = s > 255 ? 255 : s;
}

/* values strictly between last and b, counting upward modulo 256, that
   match (v & mask) == n */
static uint32_t ux_passed(const struct ux_watcher *w, uint8_t last, uint8_t b) {
  uint32_t d = (uint8_t)(b - last);
  uint32_t period = (uint32_t)w->mask + 1;
  // first step t >= 1 with ((last + t) & mask) == n
  uint32_t t0 = ((uint8_t)(w->n - last - 1) & w->mask) + 1;
  if (d < 1 + t0) return 0;
  return (d - 1 - t0) / period + 1;
}

static void ux_fire(uint8_t wid, uint8_t b) {
  struct ux_watcher *w = &ux_w[wid];
  // the host is behind: the endpoint is still busy with an old block
  if (CDC_BulkIn_occupied() && ux_since(ux_tx_last, UX_BEHIND_MS)) {
    ux_skip_add(w, 1);
    return;
  }
  tx_begin(UX_REC_EVENT, wid, b, w->skipped);
  w->skipped = 0;
  for (uint32_t j = 0; j < w->count; j++) {
    uint32_t r = ux_reg[w->first + j];
    tx_mem(w->r_space, reg_addr(r), reg_size(r));
  }
  tx_end();
}

void usbext_poll(void) {
  uint32_t cache_addr[UX_MAX_WATCHERS];  /* b_space << 24 | b_addr */
  uint32_t cache_time[UX_MAX_WATCHERS];
  uint8_t  cache_val[UX_MAX_WATCHERS];
  uint8_t  cached = 0, i, j;

  ux_tx_hold = 1;
  for (i = 0; i < ux_nw && ux_active; i++) {
    struct ux_watcher *w = &ux_w[i];
    uint32_t key = (uint32_t)w->b_space << 24 | w->b_addr;
    for (j = 0; j < cached && cache_addr[j] != key; j++);
    if (j == cached) {
      cached++;
      cache_addr[j] = key;
      cache_time[j] = ux_clock();
      cache_val[j] = ux_read_b(w);
    } else if (ux_since(cache_time[j], UX_REREAD_MS)) {
      cache_time[j] = ux_clock();
      cache_val[j] = ux_read_b(w);
    }
    uint8_t b = cache_val[j];
    if (b == w->last) continue;
    ux_skip_add(w, ux_passed(w, w->last, b));
    w->last = b;
    if ((b & w->mask) == w->n) ux_fire(i, b);
  }
  ux_tx_hold = 0;
  if (ux_active) tx_push();
}

static void ux_session_cmd(void) {
  uint8_t op = CMD[4];
  switch (op) {
  case USBEXT_OP_WATCH_GET:
    op_watch_get();
    break;
  case USBEXT_OP_WATCH_PUT:
    op_watch_put();
    break;
  case USBEXT_OP_WATCH_END:
    tx_record(UX_REC_END, 0, 0);
    ux_active = 0;
    break;
  default:
    tx_record(UX_REC_REJECTED, op, UX_REJECTED);
    break;
  }
}

/*****************************************************************************
 * entry points
 *****************************************************************************/

int usbext_active(void) {
  return ux_active;
}

/* rec_int writes a record holding an unsigned big-endian integer of n
   bytes (README section 4.1) and returns where the next record goes. */
static uint8_t *rec_int(uint8_t *rec, uint8_t tag, uint32_t v, int n) {
  rec[0] = tag;
  rec[1] = n;
  put_be(rec + 2, v, n);
  return rec + 2 + n;
}

/* INFO+EXT: the marker and records, one per value: the extensions'
   capabilities and limits (README section 4).
   Older firmware ignores EXT on INFO and sends a plain INFO, without the
   marker. */
static void op_info_ext(void) {
  uint8_t *r = rsp_begin();
  uint8_t *rec = r + UX_INFO_AREA1;
  memcpy(r + UX_INFO_MARK_AT, UX_INFO_MARK, 8);
  // ext_caps as a u64: bits 32-63 are 0. The zeroed rest of both areas
  // ends them.
  rec[0] = UX_TAG_CAPS;
  rec[1] = 8;
  put_be(rec + 6, UX_CAPS, 4);
  rec += 10;
  rec = rec_int(rec, UX_TAG_VERSION, UX_VERSION, 1);
  rec = rec_int(rec, UX_TAG_MAX_WATCHERS, UX_MAX_WATCHERS, 1);
  rec_int(rec, UX_TAG_MAX_REGIONS, UX_MAX_REGIONS, 2);
  // as in a plain INFO
  put_be(r + 256, CONFIG_FWVER, 4);
  strncpy((char *)r + 260, CONFIG_VERSION, 64);
  strncpy((char *)r + 324, DEVICE_NAME, 64);
  rsp_send(r, UX_OK);
}

void usbext_close(void) {
  ux_active = 0;
  ux_closed = 1;
  cfg_set_autosave_override(-1);
}

int usbext_cmd(FIL *fh, struct usbext_xfer *x) {
  uint8_t op = CMD[4], space = CMD[5], flags = CMD[6];

  ux_closed = 0;
  if (ux_active) {
    ux_session_cmd();
    return USBEXT_DONE;
  }
  if (op == OP_INFO && (flags & USBEXT_FLAG_EXT)) {
    op_info_ext();
    return USBEXT_DONE;
  }
  if (space == SPACE_FILE && (flags & USBEXT_FLAG_EXT)) {
    switch (op) {
    case OP_GET: return op_get_ext(fh, x);
    case OP_PUT: op_put_ext(fh); return USBEXT_DONE;
    case OP_MV:  op_mv_ext(fh);  return USBEXT_DONE;
    default: break;
    }
  }
  switch (op) {
  case USBEXT_OP_CRC:       op_crc(fh); break;
  case USBEXT_OP_STAT:      op_stat(); break;
  case USBEXT_OP_TRUNCATE:  op_truncate(fh); break;
  case USBEXT_OP_SETINFO:   op_setinfo(); break;
  case USBEXT_OP_SRAM:      op_sram(); break;
  case USBEXT_OP_WATCH:     op_watch(); break;
  case USBEXT_OP_WATCH_GET:
  case USBEXT_OP_WATCH_PUT:
  case USBEXT_OP_WATCH_END:
    // no session
    rsp_send(rsp_begin(), UX_NOT_AVAILABLE);
    break;
  default:
    return USBEXT_NONE;
  }
  return USBEXT_DONE;
}
