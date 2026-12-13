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

/* handle received requests and evaluate watchers; called from usbint_handler.
   Returns a command for the loop that called it, as usbint_handler does:
   SNES_CMD_RESET, SNES_CMD_RESET_TO_MENU, SNES_CMD_GAMELOOP (a ROM was
   loaded and started), or 0. The service stops after a request that returns
   one, so that later requests are handled after the loop has acted on it. */
int remex_service(void);

/* what the main loop is running: the menu, a game, or a game in the MSU-1
   loop (for SRAM sync, BOOT and INFO) */
#define REMEX_IN_MENU          (0)
#define REMEX_IN_GAME          (1)
#define REMEX_IN_MSU1_GAME     (2)
void remex_set_game_active(uint8_t active);

#endif
