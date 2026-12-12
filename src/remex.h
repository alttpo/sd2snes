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

   remex.h: Remex (framed, pipelined requests, region sets,
                watchers). See REMEX.md.
*/

#ifndef REMEX_H
#define REMEX_H

#include <stdint.h>

/* start a session: the CDC port is already in stream mode. Sends the hello
   frame (seq $FF) echoing the escape command's 4-byte nonce. */
void remex_start(const uint8_t *nonce);

/* end the session and clear all of its state (main loop context) */
void remex_reset(void);

/* a session is active */
int remex_active(void);

/* the protocol handler is running (a reset must wait until it returns) */
int remex_busy(void);

/* handle received requests and evaluate watchers; called from usbint_handler */
void remex_service(void);

/* tell the protocol whether a game is running (for SRAM sync) */
void remex_set_game_active(uint8_t active);

#endif
