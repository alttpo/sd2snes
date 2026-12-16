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

   usbext.h: USB protocol extensions (README.USB-Extensions.md):
             filesystem opcodes, the EXT flag, SRAM control, watch sessions
*/

#ifndef USBEXT_H
#define USBEXT_H

#include <stdint.h>
#include "ff.h"

#define USBEXT_OP_CRC         (0x10)  /* the sd2snes+ CRC opcode (filecrc.h there) */
#define USBEXT_OP_STAT        (0x11)
#define USBEXT_OP_TRUNCATE    (0x12)
#define USBEXT_OP_SETINFO     (0x13)
#define USBEXT_OP_SRAM        (0x14)
#define USBEXT_OP_WATCH       (0x15)
#define USBEXT_OP_WATCH_GET   (0x16)
#define USBEXT_OP_WATCH_PUT   (0x17)
#define USBEXT_OP_WATCH_END   (0x18)

#define USBEXT_FLAG_EXT       (0x20)  /* sd2snes+ FILEOFF on file-space GET/PUT */
#define USBEXT_FILEOFF_AT     (248)   /* GET/PUT+EXT offset, U32BE (sd2snes+ NB_USB_FILEOFF_AT) */

/* a GET+EXT data phase for the legacy GET path */
struct usbext_xfer {
  uint32_t offset;
  uint32_t size;
  uint8_t  status;
};

/* usbext_cmd results */
#define USBEXT_NONE           (0)  /* not an extension: legacy handling */
#define USBEXT_DONE           (1)  /* handled, response sent */
#define USBEXT_CONT           (2)  /* prepared: continue with the legacy data phase */

/* USB IRQ: a command block arrived. Returns whether a data phase follows,
   or -1 to apply the legacy rule. */
int usbext_recv_cmd(const volatile uint8_t *cmd);
/* USB IRQ: the size of a command block that is not 512 bytes, or 0 */
int usbext_cmd_size(const volatile uint8_t *cmd);
/* USB IRQ: whether data blocks go to usbext_recv_data */
int usbext_recv_owned(void);
/* USB IRQ: n bytes of a data phase */
void usbext_recv_data(const uint8_t *buf, uint32_t n);

/* main loop: handle a command (usbint_handler_cmd) */
int usbext_cmd(FIL *fh, struct usbext_xfer *x);
/* whether a watch session is open */
int usbext_active(void);
/* main loop: a watch session is open; evaluate the watchers */
void usbext_poll(void);
/* the USB port was closed */
void usbext_close(void);

#endif
