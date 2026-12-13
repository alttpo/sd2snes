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

   remex_int.h: what remex.c shares with the other parts of the Remex
                protocol (remexfs.c): statuses and frame I/O.
*/

#ifndef REMEX_INT_H
#define REMEX_INT_H

#include <stdint.h>

enum remex_status {
  REMEX_OK = 0x00,
  REMEX_BAD_SEQ,
  REMEX_BAD_OPCODE,
  REMEX_BAD_LENGTH,
  REMEX_BAD_ARGUMENT,
  REMEX_BAD_ADDRESS,
  REMEX_ID_RANGE,
  REMEX_ID_IN_USE,
  REMEX_ID_NOT_FOUND,
  REMEX_SET_IN_USE,
  REMEX_NO_RESOURCES,
  REMEX_BUSY,
  REMEX_NOT_AVAILABLE,
  REMEX_IO_ERROR,
  REMEX_BAD_PATH,
  REMEX_DISK_FULL
};

/* hello features */
#define REMEX_FEATURE_FS         (1 << 0)
#define REMEX_FEATURE_INFO       (1 << 1)
#define REMEX_FEATURE_RESET      (1 << 2)
#define REMEX_FEATURE_MENU_RESET (1 << 3)
#define REMEX_FEATURE_BOOT       (1 << 4)

/* The I/O functions return non-zero when the session is ending (stall,
   BREAK): the caller then returns without sending anything more. */

/* receive exactly n bytes of the request's payload; dst may be NULL to
   discard them */
int remex_rx(uint8_t *dst, uint32_t n);
int remex_skip(uint32_t n);
/* queue exactly n bytes for sending */
int remex_tx(const uint8_t *src, uint32_t n);
int remex_tx_header(uint8_t op, uint8_t seq, uint8_t status, uint16_t len);
/* empty response; response with one byte */
void remex_reply(uint8_t op, uint8_t seq, uint8_t status);
void remex_reply_u8(uint8_t op, uint8_t seq, uint8_t status, uint8_t value);
/* discard the rest of the payload, then reply */
void remex_fail(uint8_t op, uint8_t seq, uint32_t remaining, uint8_t status);
/* end the session after the current request (for an error that leaves a
   response cut short) */
void remex_end_session(void);

/* a game is running (not the menu) */
int remex_game_running(void);

/* $07: load and start the ROM file at path (CP1252, already checked by
   remexfs_boot), then reply */
void remex_boot(uint8_t op, uint8_t seq, const char *path);

#endif
