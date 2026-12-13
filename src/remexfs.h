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

   remexfs.h: Remex filesystem opcodes $60-$6F (REMEX.md section 10).
*/

#ifndef REMEXFS_H
#define REMEXFS_H

#include <stdint.h>

/* handle a request $60-$6F; the 4-byte header has been read */
void remexfs_dispatch(uint8_t op, uint8_t seq, uint16_t len);

/* handle a request $07 (boot); the 4-byte header has been read */
void remexfs_boot(uint8_t op, uint8_t seq, uint16_t len);

/* close every open file and folder (session end) */
void remexfs_reset(void);

#endif
