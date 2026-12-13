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

   remexpath.c: Remex filesystem paths. See remexpath.h.
*/

#include "integer.h"
#include "remexpath.h"

/* ccsbcs.c */
WCHAR ff_convert(WCHAR chr, UINT dir);
WCHAR ff_wtoupper(WCHAR chr);

/* replaces a byte that CP1252 leaves undefined in a name on the card */
#define REPLACEMENT_CHAR (0xFFFD)

void remex_path_begin(struct remex_path_dec *d, char *out, uint16_t max_path) {
  d->out = out;
  d->max_path = max_path;
  d->n = 0;
  d->comp = 0;
  d->bad = 0;
  d->last = 0;
  d->need = 0;
  d->cp = 0;
  d->min = 0;
}

/* the end of a component (at '/' or the end of the path): it may not be
   empty, and may not end with a space or a dot, which also rules out "."
   and ".." */
static void end_component(struct remex_path_dec *d) {
  if (!d->comp || d->last == ' ' || d->last == '.') d->bad = 1;
}

/* one decoded character */
static void put_char(struct remex_path_dec *d, uint32_t cp) {
  uint8_t c;

  if (d->n == 0) {
    // absolute paths only
    if (cp != '/') d->bad = 1;
  } else if (cp == '/') {
    end_component(d);
    d->comp = 0;
  } else {
    if (cp < 0x20 || cp == 0x7F) d->bad = 1;
    switch (cp) {
      case '"': case '*': case ':': case '<': case '>': case '?': case '\\': case '|':
        d->bad = 1;
        break;
      default:
        break;
    }
    if (++d->comp > 255) d->bad = 1;
  }
  if (cp < 0x80) {
    c = (uint8_t)cp;
  } else if (cp > 0xFFFF || !(c = (uint8_t)ff_convert((WCHAR)cp, 0))) {
    // not in code page 1252
    d->bad = 1;
    c = '_';
  }
  d->last = c;
  if (d->n >= d->max_path) {
    d->bad = 1;
    return;
  }
  d->out[d->n++] = (char)c;
}

void remex_path_feed(struct remex_path_dec *d, const uint8_t *p, uint16_t n) {
  while (n--) {
    uint8_t b = *p++;
    if (d->need) {
      if ((b & 0xC0) != 0x80) {
        // a sequence cut short; b starts something new
        d->bad = 1;
        d->need = 0;
      } else {
        d->cp = (d->cp << 6) | (b & 0x3F);
        if (--d->need == 0) {
          if (d->cp < d->min || (d->cp >= 0xD800 && d->cp <= 0xDFFF) || d->cp > 0x10FFFF) d->bad = 1;
          put_char(d, d->cp);
        }
        continue;
      }
    }
    if (b < 0x80) {
      put_char(d, b);
    } else if ((b & 0xE0) == 0xC0) {
      d->cp = b & 0x1F; d->need = 1; d->min = 0x80;
    } else if ((b & 0xF0) == 0xE0) {
      d->cp = b & 0x0F; d->need = 2; d->min = 0x800;
    } else if ((b & 0xF8) == 0xF0) {
      d->cp = b & 0x07; d->need = 3; d->min = 0x10000;
    } else {
      // a continuation byte without a lead, or $F8-$FF
      d->bad = 1;
    }
  }
}

int remex_path_end(struct remex_path_dec *d) {
  if (d->need) d->bad = 1;
  if (d->n == 0) d->bad = 1;
  // "/" alone is the root; otherwise the last component ends here
  if (d->n > 1) end_component(d);
  d->out[d->n < d->max_path ? d->n : d->max_path] = 0;
  return d->bad ? -1 : 0;
}

uint16_t remex_path_fold(uint8_t c) {
  if (c < 0x80) return (c >= 'a' && c <= 'z') ? c - 0x20 : c;
  WCHAR w = ff_convert(c, 1);
  return w ? ff_wtoupper(w) : c;
}

int remex_path_equal(const char *a, const char *b) {
  while (*a && *b) {
    if (remex_path_fold((uint8_t)*a++) != remex_path_fold((uint8_t)*b++)) return 0;
  }
  return !*a && !*b;
}

int remex_path_inside(const char *a, const char *b) {
  while (*a) {
    if (!*b || remex_path_fold((uint8_t)*a++) != remex_path_fold((uint8_t)*b++)) return 0;
  }
  return *b == '/';
}

static uint16_t to_unicode(uint8_t c) {
  if (c < 0x80) return c;
  WCHAR w = ff_convert(c, 1);
  return w ? w : REPLACEMENT_CHAR;
}

uint16_t remex_utf8_len(const char *s) {
  uint16_t n = 0;
  while (*s) {
    uint16_t w = to_unicode((uint8_t)*s++);
    n += w < 0x80 ? 1 : w < 0x800 ? 2 : 3;
  }
  return n;
}

void remex_utf8_put(const char *s, uint8_t *out) {
  while (*s) {
    uint16_t w = to_unicode((uint8_t)*s++);
    if (w < 0x80) {
      *out++ = (uint8_t)w;
    } else if (w < 0x800) {
      *out++ = 0xC0 | (w >> 6);
      *out++ = 0x80 | (w & 0x3F);
    } else {
      *out++ = 0xE0 | (w >> 12);
      *out++ = 0x80 | ((w >> 6) & 0x3F);
      *out++ = 0x80 | (w & 0x3F);
    }
  }
}
