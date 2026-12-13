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

   remexfs.c: Remex filesystem opcodes $60-$6F: files and folders on the SD
              card through FatFs, with handles whose IDs the host chooses.
              See REMEX.md section 10.

   Every request's payload is received in full before the device answers, in
   this order: BAD_LENGTH, NOT_AVAILABLE (no card), BUSY (MSU-1), the IDs,
   the paths, the other arguments. Paths are decoded and checked as they
   arrive (remexpath.c). Write data goes to the card as it arrives.

   FatFs runs with _FS_LOCK, which gives the locking of section 10.9 against
   the firmware's own open files too.
*/

#include <string.h>
#include "config.h"
#include "ff.h"
#include "diskio.h"
#include "smc.h"
#include "msu1.h"
#include "crc32.h"
#include "fileops.h"
#include "remex_int.h"
#include "remexfs.h"
#include "remexpath.h"

#define REMEXFS_MAX_HANDLES   (8)
#define REMEXFS_MAX_FILES     (2)
#define REMEXFS_MAX_DIRS      (2)
#define REMEXFS_MAX_IO        (4096)
#define REMEXFS_MAX_CRC       (65536)
/* an entry record with the longest name (section 10.5) */
#define REMEXFS_MAX_RECORD    (12 + 3 * 255)
/* the card's sector size: FatFs reads and writes at most this per call */
#define REMEXFS_CHUNK         (512)

#define OP_INFO               (0x60)
#define OP_FREE               (0x61)
#define OP_STAT               (0x62)
#define OP_MKDIR              (0x63)
#define OP_REMOVE             (0x64)
#define OP_RENAME             (0x65)
#define OP_SETINFO            (0x66)
#define OP_CLOSE_ALL          (0x67)
#define OP_OPEN               (0x68)
#define OP_CLOSE              (0x69)
#define OP_READ               (0x6A)
#define OP_WRITE              (0x6B)
#define OP_TRUNCATE           (0x6C)
#define OP_CRC                (0x6D)
#define OP_OPENDIR            (0x6E)
#define OP_READDIR            (0x6F)

#define MODE_READ             (0x01)
#define MODE_WRITE            (0x02)

extern snes_romprops_t romprops;

enum { H_FREE = 0, H_FILE, H_DIR };

struct remexfs_handle {
  uint8_t kind;  /* H_* */
  uint8_t slot;  /* index into remexfs_files or remexfs_dirs */
  uint8_t mode;  /* a file's MODE_* */
};

/* The handle table is in zeroed RAM, so that a reset before the first
   session never closes the uninitialised objects in AHB RAM. */
static struct remexfs_handle remexfs_handles[REMEXFS_MAX_HANDLES];
static FILINFO remexfs_fi;

static FIL remexfs_files[REMEXFS_MAX_FILES] IN_AHBRAM;
static DIR remexfs_dirs[REMEXFS_MAX_DIRS] IN_AHBRAM;
/* a folder's position before a $6F, to read its entries a second time */
static DIR remexfs_dir_mark IN_AHBRAM;
static char remexfs_path[REMEX_PATH_BUF] IN_AHBRAM;
static char remexfs_path2[REMEX_PATH_BUF] IN_AHBRAM;
static char remexfs_lfn[REMEX_PATH_BUF] IN_AHBRAM;
static uint8_t remexfs_buf[REMEXFS_CHUNK] IN_AHBRAM;

/*****************************************************************************
 * request payload
 *****************************************************************************/

/* the payload of the request being handled */
struct rq {
  uint8_t  op;
  uint8_t  seq;
  uint8_t  bad_length;
  uint8_t  bad_path;
  uint32_t left;     /* bytes not yet received */
};

/* receive n bytes of the payload into dst; if fewer are left, the request
   has a bad length and dst is zeroed. Non-zero: the session is ending. */
static int rq_read(struct rq *q, void *dst, uint32_t n) {
  if (q->bad_length || n > q->left) {
    q->bad_length = 1;
    memset(dst, 0, n);
    return 0;
  }
  q->left -= n;
  return remex_rx(dst, n);
}

static int rq_u8(struct rq *q, uint8_t *v) {
  return rq_read(q, v, 1);
}

static int rq_u16(struct rq *q, uint16_t *v) {
  uint8_t b[2];
  if (rq_read(q, b, 2)) return -1;
  *v = b[0] | ((uint16_t)b[1] << 8);
  return 0;
}

static int rq_u32(struct rq *q, uint32_t *v) {
  uint8_t b[4];
  if (rq_read(q, b, 4)) return -1;
  *v = b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
  return 0;
}

/* receive a path (path_len u16, then UTF-8) and decode it into out; a path
   that breaks the rules sets q->bad_path, and "/" does too unless root_ok */
static int rq_path(struct rq *q, char *out, int root_ok) {
  uint16_t n;
  uint8_t chunk[32];
  struct remex_path_dec d;

  if (rq_u16(q, &n)) return -1;
  if (q->bad_length || n > q->left) {
    q->bad_length = 1;
    out[0] = 0;
    return 0;
  }
  remex_path_begin(&d, out, REMEX_MAX_PATH);
  while (n) {
    uint16_t k = n < sizeof(chunk) ? n : sizeof(chunk);
    if (rq_read(q, chunk, k)) return -1;
    remex_path_feed(&d, chunk, k);
    n -= k;
  }
  if (remex_path_end(&d) || (!root_ok && remex_path_is_root(out))) q->bad_path = 1;
  return 0;
}

/* The payload is in: discard any excess (a bad length), then send the first
   error that applies before the request's own checks. Returns non-zero when
   the request is answered (or the session is ending). */
static int rq_done(struct rq *q, int card_needed) {
  if (q->left) {
    q->bad_length = 1;
    if (remex_skip(q->left)) return -1;
    q->left = 0;
  }
  if (q->bad_length) {
    remex_reply(q->op, q->seq, REMEX_BAD_LENGTH);
    return -1;
  }
  if (card_needed) {
    if (disk_status(0) & STA_NODISK) {
      remex_reply(q->op, q->seq, REMEX_NOT_AVAILABLE);
      return -1;
    }
    if (remex_game_running() && romprops.has_msu1 && !is_msu_free_to_save()) {
      remex_reply(q->op, q->seq, REMEX_BUSY);
      return -1;
    }
  }
  return 0;
}

static void reply_result(struct rq *q, FRESULT res) {
  if (res == FR_OK) remex_reply(q->op, q->seq, REMEX_OK);
  else remex_reply_u8(q->op, q->seq, REMEX_IO_ERROR, (uint8_t)res);
}

static inline void put_u16(uint8_t *b, uint16_t v) {
  b[0] = v & 0xFF;
  b[1] = v >> 8;
}

static inline void put_u32(uint8_t *b, uint32_t v) {
  b[0] = v & 0xFF;
  b[1] = (v >> 8) & 0xFF;
  b[2] = (v >> 16) & 0xFF;
  b[3] = v >> 24;
}

/*****************************************************************************
 * handles
 *****************************************************************************/

static int count_handles(uint8_t kind) {
  int n = 0;
  for (int i = 0; i < REMEXFS_MAX_HANDLES; i++) {
    if (remexfs_handles[i].kind == kind) n++;
  }
  return n;
}

/* a free slot of the kind's objects */
static uint8_t free_slot(uint8_t kind) {
  uint8_t used = 0;
  for (int i = 0; i < REMEXFS_MAX_HANDLES; i++) {
    if (remexfs_handles[i].kind == kind) used |= 1 << remexfs_handles[i].slot;
  }
  uint8_t slot = 0;
  while (used & (1 << slot)) slot++;
  return slot;
}

/* the status for opening a new handle on id */
static uint8_t check_new_handle(uint8_t id, uint8_t kind) {
  if (id >= REMEXFS_MAX_HANDLES) return REMEX_ID_RANGE;
  if (remexfs_handles[id].kind != H_FREE) return REMEX_ID_IN_USE;
  if (count_handles(kind) >= (kind == H_FILE ? REMEXFS_MAX_FILES : REMEXFS_MAX_DIRS)) return REMEX_NO_RESOURCES;
  return REMEX_OK;
}

/* the status for using id as a file handle opened with access (MODE_*) */
static uint8_t check_file(uint8_t id, uint8_t access) {
  if (id >= REMEXFS_MAX_HANDLES) return REMEX_ID_RANGE;
  if (remexfs_handles[id].kind == H_FREE) return REMEX_ID_NOT_FOUND;
  if (remexfs_handles[id].kind != H_FILE || !(remexfs_handles[id].mode & access)) return REMEX_BAD_ARGUMENT;
  return REMEX_OK;
}

static FIL *file_of(uint8_t id) {
  return &remexfs_files[remexfs_handles[id].slot];
}

/* close a handle, freeing its ID whatever happens */
static FRESULT close_handle(uint8_t id) {
  struct remexfs_handle *h = &remexfs_handles[id];
  FRESULT res = FR_OK;
  if (h->kind == H_FILE) {
    FIL *fp = &remexfs_files[h->slot];
    res = f_close(fp);
    if (res != FR_OK) {
      // The flush failed and FatFs still counts the file as open: drop the
      // unwritten data so that the lock is released.
      fp->flag &= ~(FA__WRITTEN | FA__DIRTY);
      f_close(fp);
    }
  } else if (h->kind == H_DIR) {
    res = f_closedir(&remexfs_dirs[h->slot]);
  }
  h->kind = H_FREE;
  return res;
}

void remexfs_reset(void) {
  for (uint8_t i = 0; i < REMEXFS_MAX_HANDLES; i++) {
    if (remexfs_handles[i].kind != H_FREE) close_handle(i);
  }
}

/*****************************************************************************
 * entry records
 *****************************************************************************/

/* the name to send for an entry, and its flags */
static const char *entry_name(const FILINFO *fi, uint8_t *flags) {
  if (fi->lfname[0]) {
    *flags = 0;
    return fi->lfname;
  }
  // no long name, or one that could not be converted (flags bit 0)
  *flags = fi->lfnlost ? 1 : 0;
  return fi->fname;
}

static void info_begin(void) {
  remexfs_fi.lfname = remexfs_lfn;
  remexfs_fi.lfsize = sizeof(remexfs_lfn);
}

static uint16_t record_size(const FILINFO *fi) {
  uint8_t flags;
  return 12 + remex_utf8_len(entry_name(fi, &flags));
}

/* send a CP1252 name as UTF-8 */
static int tx_name(const char *s) {
  uint8_t out[48];
  char piece[16];
  while (*s) {
    uint8_t n = 0;
    while (*s && n < sizeof(piece) - 1) piece[n++] = *s++;
    piece[n] = 0;
    uint16_t k = remex_utf8_len(piece);
    remex_utf8_put(piece, out);
    if (remex_tx(out, k)) return -1;
  }
  return 0;
}

static int tx_record(const FILINFO *fi) {
  uint8_t r[12];
  uint8_t flags;
  const char *name = entry_name(fi, &flags);
  put_u32(r, (fi->fattrib & AM_DIR) ? 0 : fi->fsize);
  put_u16(r + 4, fi->fdate);
  put_u16(r + 6, fi->ftime);
  r[8] = fi->fattrib & (AM_RDO | AM_HID | AM_SYS | AM_DIR | AM_ARC);
  r[9] = flags;
  put_u16(r + 10, remex_utf8_len(name));
  if (remex_tx(r, sizeof(r))) return -1;
  return tx_name(name);
}

static int is_dot_entry(const FILINFO *fi) {
  return fi->fname[0] == '.' && (fi->fname[1] == 0 || (fi->fname[1] == '.' && fi->fname[2] == 0));
}

/*****************************************************************************
 * path operations
 *****************************************************************************/

static void op_info(struct rq *q) {
  uint8_t p[12];
  if (rq_done(q, 0)) return;
  p[0] = REMEXFS_MAX_HANDLES;
  p[1] = REMEXFS_MAX_FILES;
  p[2] = REMEXFS_MAX_DIRS;
  p[3] = ((disk_status(0) & STA_NODISK) ? 0 : 0x01)
       | ((remex_game_running() && romprops.has_msu1 && !is_msu_free_to_save()) ? 0x02 : 0);
  put_u16(p + 4, REMEX_MAX_PATH);
  put_u16(p + 6, REMEXFS_MAX_IO);
  put_u32(p + 8, REMEXFS_MAX_CRC);
  if (remex_tx_header(q->op, q->seq, REMEX_OK, sizeof(p))) return;
  remex_tx(p, sizeof(p));
}

static void op_free(struct rq *q) {
  DWORD free_clusters;
  FATFS *fs;
  uint8_t p[12];
  if (rq_done(q, 1)) return;
  FRESULT res = f_getfree("/", &free_clusters, &fs);
  if (res != FR_OK) {
    reply_result(q, res);
    return;
  }
  put_u32(p, (uint32_t)fs->csize * _MAX_SS);
  put_u32(p + 4, fs->n_fatent - 2);
  put_u32(p + 8, free_clusters);
  if (remex_tx_header(q->op, q->seq, REMEX_OK, sizeof(p))) return;
  remex_tx(p, sizeof(p));
}

static void op_stat(struct rq *q) {
  if (rq_path(q, remexfs_path, 1)) return;
  if (rq_done(q, 1)) return;
  if (q->bad_path) {
    remex_reply(q->op, q->seq, REMEX_BAD_PATH);
    return;
  }
  info_begin();
  if (remex_path_is_root(remexfs_path)) {
    // FatFs has no entry for the root folder
    memset(&remexfs_fi, 0, sizeof(remexfs_fi));
    info_begin();
    remexfs_lfn[0] = 0;
    remexfs_fi.fattrib = AM_DIR;
  } else {
    FRESULT res = f_stat(remexfs_path, &remexfs_fi);
    if (res != FR_OK) {
      reply_result(q, res);
      return;
    }
  }
  if (remex_tx_header(q->op, q->seq, REMEX_OK, record_size(&remexfs_fi))) return;
  tx_record(&remexfs_fi);
}

/* whether path names a folder */
static int is_folder(const char *path) {
  info_begin();
  return f_stat(path, &remexfs_fi) == FR_OK && (remexfs_fi.fattrib & AM_DIR);
}

static FRESULT make_folder(char *path, uint8_t exist_ok, uint8_t parents) {
  FRESULT res;
  if (parents) {
    // each parent from the root down, as in "mkdir -p"
    for (char *p = path + 1; *p; p++) {
      if (*p != '/') continue;
      *p = 0;
      res = f_mkdir(path);
      if (res == FR_EXIST && !is_folder(path)) res = FR_NO_PATH;
      *p = '/';
      if (res != FR_OK && res != FR_EXIST) return res;
    }
  }
  res = f_mkdir(path);
  if (res == FR_EXIST && exist_ok && is_folder(path)) res = FR_OK;
  return res;
}

static void op_mkdir(struct rq *q) {
  uint8_t flags;
  if (rq_u8(q, &flags) || rq_path(q, remexfs_path, 0)) return;
  if (rq_done(q, 1)) return;
  if (q->bad_path)  { remex_reply(q->op, q->seq, REMEX_BAD_PATH); return; }
  if (flags & ~0x03) { remex_reply(q->op, q->seq, REMEX_BAD_ARGUMENT); return; }
  reply_result(q, make_folder(remexfs_path, flags & 0x01, flags & 0x02));
}

/* FR_LOCKED if path is a folder open on a handle, else FR_OK. FatFs' locks
   do not cover this: it keys an open folder by its own cluster, but a
   remove or rename by its entry in the parent folder. */
static FRESULT check_folder_open(const char *path) {
  if (!count_handles(H_DIR)) return FR_OK;
  if (f_opendir(&remexfs_dir_mark, path) != FR_OK) return FR_OK;  // not a folder
  FRESULT res = FR_OK;
  for (int i = 0; i < REMEXFS_MAX_HANDLES; i++) {
    if (remexfs_handles[i].kind == H_DIR && remexfs_dirs[remexfs_handles[i].slot].sclust == remexfs_dir_mark.sclust) {
      res = FR_LOCKED;
    }
  }
  f_closedir(&remexfs_dir_mark);
  return res;
}

static void op_remove(struct rq *q) {
  if (rq_path(q, remexfs_path, 0)) return;
  if (rq_done(q, 1)) return;
  if (q->bad_path) { remex_reply(q->op, q->seq, REMEX_BAD_PATH); return; }
  FRESULT res = check_folder_open(remexfs_path);
  if (res == FR_OK) res = f_unlink(remexfs_path);
  reply_result(q, res);
}

/* rename from to to, which name the same entry, through a temporary name:
   FatFs refuses a rename onto an existing name, even the entry's own */
static FRESULT rename_case(const char *from, const char *to) {
  char *tmp = (char *)remexfs_buf;
  const char *slash = strrchr(from, '/');
  size_t dir = slash - from;
  FRESULT res = FR_EXIST;

  memcpy(tmp, from, dir);
  for (uint8_t i = 0; i < 16 && res == FR_EXIST; i++) {
    static const char hex[] = "0123456789ABCDEF";
    strcpy(tmp + dir, "/~remex0.tmp");
    tmp[dir + 7] = hex[i];
    res = f_rename(from, tmp);
  }
  if (res != FR_OK) return res;
  res = f_rename(tmp, to);
  if (res != FR_OK) f_rename(tmp, from);
  return res;
}

static void op_rename(struct rq *q) {
  uint8_t flags;
  FRESULT res;
  if (rq_u8(q, &flags) || rq_path(q, remexfs_path, 0) || rq_path(q, remexfs_path2, 0)) return;
  if (rq_done(q, 1)) return;
  if (q->bad_path)  { remex_reply(q->op, q->seq, REMEX_BAD_PATH); return; }
  if (flags & ~0x01) { remex_reply(q->op, q->seq, REMEX_BAD_ARGUMENT); return; }
  // into itself or one of its own subfolders
  if (remex_path_inside(remexfs_path, remexfs_path2)) { remex_reply(q->op, q->seq, REMEX_BAD_PATH); return; }

  if ((res = check_folder_open(remexfs_path)) != FR_OK) {
    reply_result(q, res);
    return;
  }
  if (remex_path_equal(remexfs_path, remexfs_path2)) {
    reply_result(q, rename_case(remexfs_path, remexfs_path2));
    return;
  }
  if (flags & 0x01) {
    // replace: the source must exist before the destination goes
    info_begin();
    res = f_stat(remexfs_path, &remexfs_fi);
    if (res == FR_OK) {
      res = f_stat(remexfs_path2, &remexfs_fi);
      if (res == FR_OK) {
        if (remexfs_fi.fattrib & AM_DIR) res = FR_EXIST;
        else if (remexfs_fi.fattrib & AM_RDO) res = FR_DENIED;
        else res = f_unlink(remexfs_path2);
      } else if (res == FR_NO_FILE) {
        res = FR_OK;
      }
    }
    if (res != FR_OK) {
      reply_result(q, res);
      return;
    }
  }
  reply_result(q, f_rename(remexfs_path, remexfs_path2));
}

static void op_setinfo(struct rq *q) {
  uint8_t flags, attr, mask;
  uint16_t fdate, ftime;
  FRESULT res = FR_OK;
  if (rq_u8(q, &flags) || rq_u16(q, &fdate) || rq_u16(q, &ftime) || rq_u8(q, &attr) || rq_u8(q, &mask)
      || rq_path(q, remexfs_path, 0)) return;
  if (rq_done(q, 1)) return;
  if (q->bad_path) { remex_reply(q->op, q->seq, REMEX_BAD_PATH); return; }
  if ((flags & ~0x03) || (mask & ~(AM_RDO | AM_HID | AM_SYS | AM_ARC))) {
    remex_reply(q->op, q->seq, REMEX_BAD_ARGUMENT);
    return;
  }
  if (!flags) {
    // nothing to change, but the entry must exist
    info_begin();
    res = f_stat(remexfs_path, &remexfs_fi);
  }
  if (res == FR_OK && (flags & 0x02)) res = f_chmod(remexfs_path, attr, mask);
  if (res == FR_OK && (flags & 0x01)) {
    remexfs_fi.fdate = fdate;
    remexfs_fi.ftime = ftime;
    res = f_utime(remexfs_path, &remexfs_fi);
  }
  reply_result(q, res);
}

/*****************************************************************************
 * files
 *****************************************************************************/

static void op_close_all(struct rq *q) {
  if (rq_done(q, 0)) return;
  remexfs_reset();
  remex_reply(q->op, q->seq, REMEX_OK);
}

static void op_open(struct rq *q) {
  uint8_t id, mode, st;
  if (rq_u8(q, &id) || rq_u8(q, &mode) || rq_path(q, remexfs_path, 0)) return;
  if (rq_done(q, 1)) return;
  if ((st = check_new_handle(id, H_FILE))) { remex_reply(q->op, q->seq, st); return; }
  if (q->bad_path) { remex_reply(q->op, q->seq, REMEX_BAD_PATH); return; }
  uint8_t disp = (mode >> 2) & 3;
  if ((mode & 0xF0) || !(mode & (MODE_READ | MODE_WRITE)) || (disp && !(mode & MODE_WRITE))) {
    remex_reply(q->op, q->seq, REMEX_BAD_ARGUMENT);
    return;
  }

  static const BYTE disps[4] = { FA_OPEN_EXISTING, FA_CREATE_NEW, FA_CREATE_ALWAYS, FA_OPEN_ALWAYS };
  BYTE fa = disps[disp];
  if (mode & MODE_READ) fa |= FA_READ;
  if (mode & MODE_WRITE) fa |= FA_WRITE;
  uint8_t slot = free_slot(H_FILE);
  FIL *fp = &remexfs_files[slot];
  FRESULT res = f_open(fp, remexfs_path, fa);
  // FatFs says FR_NO_FILE for a folder opened as a file
  if (res == FR_NO_FILE && is_folder(remexfs_path)) res = FR_DENIED;
  if (res != FR_OK) {
    reply_result(q, res);
    return;
  }
  remexfs_handles[id].kind = H_FILE;
  remexfs_handles[id].slot = slot;
  remexfs_handles[id].mode = mode & (MODE_READ | MODE_WRITE);
  uint8_t p[4];
  put_u32(p, fp->fsize);
  if (remex_tx_header(q->op, q->seq, REMEX_OK, sizeof(p))) return;
  remex_tx(p, sizeof(p));
}

static void op_close(struct rq *q) {
  uint8_t id;
  if (rq_u8(q, &id)) return;
  if (rq_done(q, 0)) return;
  if (id >= REMEXFS_MAX_HANDLES)              { remex_reply(q->op, q->seq, REMEX_ID_RANGE); return; }
  if (remexfs_handles[id].kind == H_FREE)     { remex_reply(q->op, q->seq, REMEX_ID_NOT_FOUND); return; }
  reply_result(q, close_handle(id));
}

/* read the next n (at most REMEXFS_CHUNK) bytes of fp into remexfs_buf */
static FRESULT read_chunk(FIL *fp, UINT n) {
  UINT got;
  FRESULT res = f_read(fp, remexfs_buf, n, &got);
  if (res == FR_OK && got != n) res = FR_DISK_ERR;  // the file ended early
  return res;
}

static void op_read(struct rq *q) {
  uint8_t id, st;
  uint32_t offset;
  uint16_t count;
  if (rq_u8(q, &id) || rq_u32(q, &offset) || rq_u16(q, &count)) return;
  if (rq_done(q, 1)) return;
  if ((st = check_file(id, MODE_READ)))       { remex_reply(q->op, q->seq, st); return; }
  if (count == 0 || count > REMEXFS_MAX_IO)  { remex_reply(q->op, q->seq, REMEX_BAD_ARGUMENT); return; }

  FIL *fp = file_of(id);
  uint16_t n = offset >= fp->fsize ? 0 : (fp->fsize - offset < count ? fp->fsize - offset : count);
  if (!n) {
    remex_reply(q->op, q->seq, REMEX_OK);
    return;
  }
  // the first piece before the response starts, so that most errors can
  // still be reported
  UINT k = n < REMEXFS_CHUNK ? n : REMEXFS_CHUNK;
  FRESULT res = f_lseek(fp, offset);
  if (res == FR_OK) res = read_chunk(fp, k);
  if (res != FR_OK) {
    reply_result(q, res);
    return;
  }
  if (remex_tx_header(q->op, q->seq, REMEX_OK, n)) return;
  for (;;) {
    if (remex_tx(remexfs_buf, k)) return;
    n -= k;
    if (!n) return;
    k = n < REMEXFS_CHUNK ? n : REMEXFS_CHUNK;
    if (read_chunk(fp, k) != FR_OK) {
      // the response is cut short: the host cannot tell where it ends
      remex_end_session();
      return;
    }
  }
}

static void op_write(uint8_t op, uint8_t seq, uint16_t len) {
  uint8_t h[6], st;
  struct rq q = { .op = op, .seq = seq, .left = len };

  if (len < 7 || len - 6 > REMEXFS_MAX_IO) {
    remex_fail(op, seq, len, REMEX_BAD_LENGTH);
    return;
  }
  if (rq_read(&q, h, sizeof(h))) return;
  uint32_t left = q.left;
  uint8_t id = h[0], flags = h[1];
  uint32_t offset = h[2] | ((uint32_t)h[3] << 8) | ((uint32_t)h[4] << 16) | ((uint32_t)h[5] << 24);

  // the checks come before any data is written
  if (disk_status(0) & STA_NODISK) {
    st = REMEX_NOT_AVAILABLE;
  } else if (remex_game_running() && romprops.has_msu1 && !is_msu_free_to_save()) {
    st = REMEX_BUSY;
  } else if ((st = check_file(id, MODE_WRITE))) {
  } else if ((flags & ~0x01) || offset > file_of(id)->fsize || (uint64_t)offset + left > 0xFFFFFFFFu) {
    st = REMEX_BAD_ARGUMENT;
  }
  if (st) {
    remex_fail(op, seq, left, st);
    return;
  }

  FIL *fp = file_of(id);
  FRESULT res = f_lseek(fp, offset);
  uint32_t written = 0;
  uint8_t full = 0;
  while (left) {
    UINT k = left < REMEXFS_CHUNK ? left : REMEXFS_CHUNK;
    if (remex_rx(remexfs_buf, k)) return;
    left -= k;
    // after an error or a full card, the rest is received and dropped
    if (res == FR_OK && !full) {
      UINT put;
      res = f_write(fp, remexfs_buf, k, &put);
      written += put;
      if (res == FR_OK && put < k) full = 1;
    }
  }
  if (res != FR_OK) {
    remex_reply_u8(op, seq, REMEX_IO_ERROR, (uint8_t)res);
    return;
  }
  if (full) {
    uint8_t p[2];
    put_u16(p, (uint16_t)written);
    if (remex_tx_header(op, seq, REMEX_DISK_FULL, sizeof(p))) return;
    remex_tx(p, sizeof(p));
    return;
  }
  if (flags & 0x01) res = f_sync(fp);
  if (res == FR_OK) remex_reply(op, seq, REMEX_OK);
  else remex_reply_u8(op, seq, REMEX_IO_ERROR, (uint8_t)res);
}

static void op_truncate(struct rq *q) {
  uint8_t id, st;
  uint32_t size;
  if (rq_u8(q, &id) || rq_u32(q, &size)) return;
  if (rq_done(q, 1)) return;
  if ((st = check_file(id, MODE_WRITE)))  { remex_reply(q->op, q->seq, st); return; }
  FIL *fp = file_of(id);
  if (size > fp->fsize)                   { remex_reply(q->op, q->seq, REMEX_BAD_ARGUMENT); return; }
  FRESULT res = f_lseek(fp, size);
  if (res == FR_OK) res = f_truncate(fp);
  reply_result(q, res);
}

static void op_crc(struct rq *q) {
  uint8_t id, st;
  uint32_t offset, length, crc;
  if (rq_u8(q, &id) || rq_u32(q, &offset) || rq_u32(q, &length) || rq_u32(q, &crc)) return;
  if (rq_done(q, 1)) return;
  if ((st = check_file(id, MODE_READ)))  { remex_reply(q->op, q->seq, st); return; }
  FIL *fp = file_of(id);
  if (length > REMEXFS_MAX_CRC || (uint64_t)offset + length > fp->fsize) {
    remex_reply(q->op, q->seq, REMEX_BAD_ARGUMENT);
    return;
  }

  // zlib's crc32(crc, data, length): the reflected CRC-32 with the
  // pre- and post-inversion applied to crc
  FRESULT res = FR_OK;
  if (length) {
    crc ^= 0xFFFFFFFF;
    res = f_lseek(fp, offset);
    while (res == FR_OK && length) {
      UINT k = length < REMEXFS_CHUNK ? length : REMEXFS_CHUNK;
      res = read_chunk(fp, k);
      for (UINT i = 0; res == FR_OK && i < k; i++) crc = crc32_update(crc, remexfs_buf[i]);
      length -= k;
    }
    crc ^= 0xFFFFFFFF;
  }
  if (res != FR_OK) {
    reply_result(q, res);
    return;
  }
  uint8_t p[4];
  put_u32(p, crc);
  if (remex_tx_header(q->op, q->seq, REMEX_OK, sizeof(p))) return;
  remex_tx(p, sizeof(p));
}

/*****************************************************************************
 * folders
 *****************************************************************************/

static void op_opendir(struct rq *q) {
  uint8_t id, st;
  if (rq_u8(q, &id) || rq_path(q, remexfs_path, 1)) return;
  if (rq_done(q, 1)) return;
  if ((st = check_new_handle(id, H_DIR))) { remex_reply(q->op, q->seq, st); return; }
  if (q->bad_path)                       { remex_reply(q->op, q->seq, REMEX_BAD_PATH); return; }
  uint8_t slot = free_slot(H_DIR);
  FRESULT res = f_opendir(&remexfs_dirs[slot], remexfs_path);
  if (res == FR_OK) {
    remexfs_handles[id].kind = H_DIR;
    remexfs_handles[id].slot = slot;
  }
  reply_result(q, res);
}

/* the next entry to list, skipping "." and ".."; FR_OK with an empty fname
   at the end of the folder */
static FRESULT next_entry(DIR *dp) {
  FRESULT res;
  do {
    info_begin();
    res = f_readdir(dp, &remexfs_fi);
  } while (res == FR_OK && remexfs_fi.fname[0] && is_dot_entry(&remexfs_fi));
  return res;
}

/* Entries are read twice: once to see how many fit in max_bytes, then, from
   a copy of the folder's position, again to send them. */
static void op_readdir(struct rq *q) {
  uint8_t id;
  uint16_t max_bytes;
  if (rq_u8(q, &id) || rq_u16(q, &max_bytes)) return;
  if (rq_done(q, 1)) return;
  if (id >= REMEXFS_MAX_HANDLES)            { remex_reply(q->op, q->seq, REMEX_ID_RANGE); return; }
  if (remexfs_handles[id].kind == H_FREE)   { remex_reply(q->op, q->seq, REMEX_ID_NOT_FOUND); return; }
  if (remexfs_handles[id].kind != H_DIR || max_bytes < 1 + REMEXFS_MAX_RECORD) {
    remex_reply(q->op, q->seq, REMEX_BAD_ARGUMENT);
    return;
  }

  DIR *dp = &remexfs_dirs[remexfs_handles[id].slot];
  uint8_t count = 0;
  uint32_t total = 1;
  FRESULT res;
  memcpy(&remexfs_dir_mark, dp, sizeof(DIR));
  while (count < 255) {
    if ((res = next_entry(dp)) != FR_OK) {
      memcpy(dp, &remexfs_dir_mark, sizeof(DIR));
      reply_result(q, res);
      return;
    }
    if (!remexfs_fi.fname[0]) break;
    uint16_t size = record_size(&remexfs_fi);
    if (total + size > max_bytes) break;
    total += size;
    count++;
  }

  memcpy(dp, &remexfs_dir_mark, sizeof(DIR));
  if (remex_tx_header(q->op, q->seq, REMEX_OK, total)) return;
  if (remex_tx(&count, 1)) return;
  total--;
  for (uint8_t i = 0; i < count; i++) {
    uint16_t size = 0;
    if (next_entry(dp) == FR_OK && remexfs_fi.fname[0]) size = record_size(&remexfs_fi);
    if (!size || size > total) {
      // the card no longer gives the entries it gave a moment ago, and the
      // response cannot be completed
      remex_end_session();
      return;
    }
    total -= size;
    if (tx_record(&remexfs_fi)) return;
  }
}

/*****************************************************************************
 * dispatch
 *****************************************************************************/

/*****************************************************************************
 * $07 boot (REMEX.md section 15.4): the request and its checks; remex_boot
 * in remex.c loads the ROM
 *****************************************************************************/

void remexfs_boot(uint8_t op, uint8_t seq, uint16_t len) {
  struct rq q = { .op = op, .seq = seq, .left = len };
  uint8_t flags;
  if (rq_u8(&q, &flags)) return;
  if (rq_path(&q, remexfs_path, 0)) return;
  if (rq_done(&q, 1)) return;
  if (q.bad_path) {
    remex_reply(op, seq, REMEX_BAD_PATH);
    return;
  }
  if (flags) {
    remex_reply(op, seq, REMEX_BAD_ARGUMENT);
    return;
  }
  info_begin();
  FRESULT res = f_stat(remexfs_path, &remexfs_fi);
  if (res != FR_OK) {
    reply_result(&q, res);
    return;
  }
  // a folder, or a name without an extension (the firmware derives the
  // .srm/.msu names from it) cannot be booted
  const char *name = strrchr(remexfs_path, '/') + 1;
  if ((remexfs_fi.fattrib & AM_DIR) || !strchr(name, '.')) {
    remex_reply(op, seq, REMEX_BAD_ARGUMENT);
    return;
  }
  // a file open for writing (FR_LOCKED) fails here, before the game stops
  file_open((uint8_t *)remexfs_path, FA_READ);
  res = file_res;
  file_close();
  if (res != FR_OK) {
    reply_result(&q, res);
    return;
  }
  // nobody is writing it, so the size f_stat gave is current
  if (!remexfs_fi.fsize) {
    remex_reply(op, seq, REMEX_BAD_ARGUMENT);
    return;
  }
  remex_boot(op, seq, remexfs_path);
}

void remexfs_dispatch(uint8_t op, uint8_t seq, uint16_t len) {
  struct rq q = { .op = op, .seq = seq, .left = len };
  switch (op) {
    case OP_INFO:      op_info(&q); return;
    case OP_FREE:      op_free(&q); return;
    case OP_STAT:      op_stat(&q); return;
    case OP_MKDIR:     op_mkdir(&q); return;
    case OP_REMOVE:    op_remove(&q); return;
    case OP_RENAME:    op_rename(&q); return;
    case OP_SETINFO:   op_setinfo(&q); return;
    case OP_CLOSE_ALL: op_close_all(&q); return;
    case OP_OPEN:      op_open(&q); return;
    case OP_CLOSE:     op_close(&q); return;
    case OP_READ:      op_read(&q); return;
    case OP_WRITE:     op_write(op, seq, len); return;
    case OP_TRUNCATE:  op_truncate(&q); return;
    case OP_CRC:       op_crc(&q); return;
    case OP_OPENDIR:   op_opendir(&q); return;
    case OP_READDIR:   op_readdir(&q); return;
    default:           remex_fail(op, seq, len, REMEX_BAD_OPCODE); return;
  }
}
