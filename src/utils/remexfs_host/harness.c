/* remexfs_host: the firmware's Remex filesystem code (remexfs.c, remexpath.c,
   FatFs) on a host, serving a FAT image file as the SD card over Remex on
   TCP, for utils/remextest.py --fs-only. See README.

   Only what the filesystem tests need is here: entering the session (the
   escape block, as snes9x's emulated FXPAK takes it), $00 exit, $01 hello,
   $60-$6F, and $07 boot, which runs the firmware's checks (remexfs_boot) and
   then only logs the path instead of loading a ROM (remex_boot below). Reconnecting stands in for BREAK and ends the session.
*/

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ff.h"
#include "diskio.h"
#include "smc.h"
#include "remex_int.h"
#include "remexfs.h"

/* what ff.c and remexfs.c take from the rest of the firmware */
int sd_offload, ff_sd_offload, sd_offload_tgt, newcard;
int sd_offload_partial;
uint16_t sd_offload_partial_start, sd_offload_partial_end;
volatile enum diskstates disk_state = DISK_OK;
snes_romprops_t romprops;
int is_msu_free_to_save(void) { return 1; }
int remex_game_running(void) { return 0; }

/* fileops.c, for remexfs_boot */
FRESULT file_res;
static FIL file_handle;
void file_open(const uint8_t *filename, BYTE flags) { file_res = f_open(&file_handle, (const TCHAR *)filename, flags); }
void file_close(void) { file_res = f_close(&file_handle); }

/* $07 after its checks passed: no SNES here, so the boot only replies OK
   and logs the path */
void remex_boot(uint8_t op, uint8_t seq, const char *path) {
  fprintf(stderr, "remexfs_host: boot %s\n", path);
  remex_reply(op, seq, REMEX_OK);
}

/*****************************************************************************
 * the card: an image file
 *****************************************************************************/

static int img = -1;
static DWORD img_sectors;

DSTATUS disk_initialize(BYTE pdrv) { return img < 0 ? STA_NOINIT | STA_NODISK : 0; }
DSTATUS disk_status(BYTE pdrv) { return img < 0 ? STA_NOINIT | STA_NODISK : 0; }

DRESULT disk_read(BYTE pdrv, BYTE *buff, DWORD sector, UINT count) {
  if (sector + count > img_sectors) return RES_PARERR;
  return pread(img, buff, count * 512, (off_t)sector * 512) == (ssize_t)count * 512 ? RES_OK : RES_ERROR;
}

DRESULT disk_write(BYTE pdrv, const BYTE *buff, DWORD sector, UINT count) {
  if (sector + count > img_sectors) return RES_PARERR;
  return pwrite(img, buff, count * 512, (off_t)sector * 512) == (ssize_t)count * 512 ? RES_OK : RES_ERROR;
}

DRESULT disk_ioctl(BYTE pdrv, BYTE cmd, void *buff) {
  switch (cmd) {
    case CTRL_SYNC: return RES_OK;
    case GET_SECTOR_COUNT: *(DWORD *)buff = img_sectors; return RES_OK;
    case GET_SECTOR_SIZE: *(WORD *)buff = 512; return RES_OK;
    default: return RES_PARERR;
  }
}

DWORD get_fattime(void) {
  time_t t = time(NULL);
  struct tm *tm = localtime(&t);
  return ((DWORD)(tm->tm_year - 80) << 25) | ((DWORD)(tm->tm_mon + 1) << 21) | ((DWORD)tm->tm_mday << 16)
       | ((DWORD)tm->tm_hour << 11) | ((DWORD)tm->tm_min << 5) | ((DWORD)tm->tm_sec >> 1);
}

/*****************************************************************************
 * Remex frames on a TCP connection
 *****************************************************************************/

static int conn = -1;
static int session_over;
static uint8_t txbuf[1 << 16];
static size_t txlen;

static void flush_tx(void) {
  size_t off = 0;
  while (conn >= 0 && off < txlen) {
    ssize_t n = send(conn, txbuf + off, txlen - off, 0);
    if (n <= 0) { session_over = 1; break; }
    off += n;
  }
  txlen = 0;
}

int remex_rx(uint8_t *dst, uint32_t n) {
  uint8_t scratch[256];
  if (session_over) return -1;
  flush_tx();
  while (n) {
    size_t want = dst ? n : (n < sizeof(scratch) ? n : sizeof(scratch));
    ssize_t got = recv(conn, dst ? dst : scratch, want, 0);
    if (got <= 0) { session_over = 1; return -1; }
    if (dst) dst += got;
    n -= got;
  }
  return 0;
}

int remex_skip(uint32_t n) { return remex_rx(NULL, n); }

int remex_tx(const uint8_t *src, uint32_t n) {
  if (session_over) return -1;
  while (n) {
    size_t k = sizeof(txbuf) - txlen < n ? sizeof(txbuf) - txlen : n;
    memcpy(txbuf + txlen, src, k);
    txlen += k;
    src += k;
    n -= k;
    if (txlen == sizeof(txbuf)) flush_tx();
  }
  return 0;
}

int remex_tx_header(uint8_t op, uint8_t seq, uint8_t status, uint16_t len) {
  uint8_t h[5] = { op, seq, status, len & 0xFF, len >> 8 };
  return remex_tx(h, 5);
}

void remex_reply(uint8_t op, uint8_t seq, uint8_t status) { remex_tx_header(op, seq, status, 0); }

void remex_reply_u8(uint8_t op, uint8_t seq, uint8_t status, uint8_t value) {
  if (!remex_tx_header(op, seq, status, 1)) remex_tx(&value, 1);
}

void remex_fail(uint8_t op, uint8_t seq, uint32_t remaining, uint8_t status) {
  if (!remex_skip(remaining)) remex_reply(op, seq, status);
}

void remex_end_session(void) { session_over = 1; }

static void send_hello(uint8_t seq, const uint8_t *nonce) {
  uint8_t p[20] = { 0 };
  memcpy(p, nonce, 4);
  p[4] = 1;      /* version */
  p[7] = 0x01;   /* auto-save enabled */
  memcpy(p + 10, "HOST", 4);
  p[16] = REMEX_FEATURE_FS | REMEX_FEATURE_BOOT;
  if (!remex_tx_header(0x01, seq, REMEX_OK, sizeof(p))) remex_tx(p, sizeof(p));
}

/* one session: returns 1 after $00 exit, 0 when the connection ends */
static int session(void) {
  uint8_t block[512], hdr[4], expect = 0;
  // legacy mode: only the escape command is understood here
  do {
    if (remex_rx(block, sizeof(block))) return 0;
  } while (memcmp(block, "USBA", 4) || block[4] != 0x10);
  send_hello(0xFF, block + 8);
  while (!session_over) {
    if (remex_rx(hdr, 4)) break;
    uint8_t op = hdr[0], seq = hdr[1];
    uint16_t len = hdr[2] | (hdr[3] << 8);
    if (seq != expect) {
      if (!remex_skip(len)) remex_reply_u8(op & 0x7F, seq, REMEX_BAD_SEQ, expect);
      expect = seq + 1;
      continue;
    }
    expect = seq + 1;
    if (op == 0x00) {
      remex_fail(op, seq, len, len ? REMEX_BAD_LENGTH : REMEX_OK);
      if (!len) {
        flush_tx();
        remexfs_reset();
        return 1;
      }
    } else if (op == 0x01 && len == 4) {
      uint8_t nonce[4];
      if (!remex_rx(nonce, 4)) send_hello(seq, nonce);
    } else if (op == 0x07) {
      remexfs_boot(op, seq, len);
    } else if (op >= 0x60 && op <= 0x6F) {
      remexfs_dispatch(op, seq, len);
    } else {
      remex_fail(op & 0x7F, seq, len, REMEX_BAD_OPCODE);
    }
  }
  flush_tx();
  return 0;
}

static void serve(void) {
  session_over = 0;
  txlen = 0;
  while (session());
}

int main(int argc, char **argv) {
  static FATFS fatfs;
  struct stat st;
  if (argc == 4 && !strcmp(argv[1], "--format")) {
    // a new image of the given size in MiB, FAT32 with 32 KiB clusters as
    // on most SD cards (FAT32 needs at least 2 GiB with those)
    img = open(argv[2], O_RDWR | O_CREAT | O_TRUNC, 0644);
    img_sectors = (DWORD)atoi(argv[3]) * 2048;
    if (img < 0 || ftruncate(img, (off_t)img_sectors * 512)) { perror(argv[2]); return 1; }
    FRESULT res = f_mount(&fatfs, "/", 0);
    if (res == FR_OK) res = f_mkfs("/", 1, 32768);
    if (res != FR_OK) { fprintf(stderr, "f_mkfs: %d\n", res); return 1; }
    return 0;
  }
  if (argc != 3) {
    fprintf(stderr, "usage: %s IMAGE PORT\n       %s --format IMAGE MIB\n", argv[0], argv[0]);
    return 2;
  }
  img = open(argv[1], O_RDWR);
  if (img < 0 || fstat(img, &st)) { perror(argv[1]); return 1; }
  img_sectors = st.st_size / 512;
  FRESULT res = f_mount(&fatfs, "/", 1);
  if (res != FR_OK) { fprintf(stderr, "f_mount: %d\n", res); return 1; }

  int ls = socket(AF_INET, SOCK_STREAM, 0), one = 1;
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(atoi(argv[2])),
                           .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  if (bind(ls, (struct sockaddr *)&a, sizeof(a)) || listen(ls, 1)) { perror("listen"); return 1; }
  fprintf(stderr, "remexfs_host: %s (%lu sectors) on 127.0.0.1:%s\n", argv[1], (unsigned long)img_sectors, argv[2]);
  for (;;) {
    conn = accept(ls, NULL, NULL);
    if (conn < 0) continue;
    setsockopt(conn, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    serve();
    close(conn);
    conn = -1;
    // the session ended (exit, BREAK, error): as remex_reset does
    remexfs_reset();
  }
}
