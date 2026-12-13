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

   remexpath.h: Remex filesystem paths (REMEX.md section 10.3): a streaming
                UTF-8 to code page 1252 decoder that applies the path rules,
                and the conversions back for names in responses.

   No dependencies beyond ff_convert/ff_wtoupper (ccsbcs.c), so that it can
   be tested on a host (tests/remexpath_test.c).
*/

#ifndef REMEXPATH_H
#define REMEXPATH_H

#include <stdint.h>

/* longest path the firmware accepts, in CP1252 bytes (FatFs' _MAX_LFN) */
#define REMEX_MAX_PATH        (255)
/* a decoded path's buffer: the path and its terminating NUL */
#define REMEX_PATH_BUF        (REMEX_MAX_PATH + 1)

struct remex_path_dec {
  char     *out;      /* CP1252, NUL-terminated by remex_path_end */
  uint16_t max_path;
  uint16_t n;         /* bytes in out */
  uint16_t comp;      /* characters in the current component */
  uint8_t  bad;
  uint8_t  last;      /* the current component's last character */
  uint8_t  need;      /* UTF-8 continuation bytes still due */
  uint32_t cp;        /* code point being decoded */
  uint32_t min;       /* smallest code point its length may encode */
};

/* start decoding into out, which has room for max_path + 1 bytes */
void remex_path_begin(struct remex_path_dec *d, char *out, uint16_t max_path);

/* decode the next n bytes of the path */
void remex_path_feed(struct remex_path_dec *d, const uint8_t *p, uint16_t n);

/* finish: 0 if the path is valid (out then holds it, NUL-terminated),
   -1 if it breaks a rule. */
int remex_path_end(struct remex_path_dec *d);

/* the path is the root folder, "/" */
static inline int remex_path_is_root(const char *path) {
  return path[0] == '/' && path[1] == 0;
}

/* a CP1252 character as FAT compares it: its upper-case Unicode value */
uint16_t remex_path_fold(uint8_t c);

/* whether path b is a (case-insensitive) descendant of folder path a */
int remex_path_inside(const char *a, const char *b);

/* whether paths a and b name the same file, case-insensitively */
int remex_path_equal(const char *a, const char *b);

/* the UTF-8 length of a CP1252 string */
uint16_t remex_utf8_len(const char *s);

/* write a CP1252 string as UTF-8 to out (remex_utf8_len bytes) */
void remex_utf8_put(const char *s, uint8_t *out);

#endif
