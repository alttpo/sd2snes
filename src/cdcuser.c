/*----------------------------------------------------------------------------
 *      U S B  -  K e r n e l
 *----------------------------------------------------------------------------
 *      Name:    cdcuser.c
 *      Purpose: USB Communication Device Class User module
 *      Version: V1.10
 *----------------------------------------------------------------------------
*      This software is supplied "AS IS" without any warranties, express,
 *      implied or statutory, including but not limited to the implied
 *      warranties of fitness for purpose, satisfactory quality and
 *      noninfringement. Keil extends you a royalty-free right to reproduce
 *      and distribute executable files created using this software for use
 *      on NXP Semiconductors LPC microcontroller devices only. Nothing else
 *      gives you the right to use this software.
 *
 * Copyright (c) 2009 Keil - An ARM Company. All rights reserved.
 *---------------------------------------------------------------------------*/

#include <stdint.h>

#include "config.h"
#include "uart.h"

#include "usb.h"
#include "usbhw.h"
#include "usbreg.h"
#include "usbcfg.h"
#include "usbcore.h"
#include "cdc.h"
#include "cdcuser.h"
#include "timer.h"

#include "usbinterface.h"
#include CONFIG_MCU_H //interrupt disable

unsigned char BulkBufIn  [USB_CDC_BUFINSIZE];            // Buffer to store USB IN  packet
unsigned char BulkBufOut [USB_CDC_BUFOUTSIZE];            // Buffer to store USB OUT packet
unsigned char NotificationBuf [10];
unsigned char soft_bulkin_int=0;

volatile uint32_t cdc_bulkIN_count    = 0;
volatile uint8_t *cdc_bulkIN_ptr      = NULL;
volatile uint8_t  cdc_bulkIN_occupied = 0;
volatile uint8_t  cdc_bulkIN_ZLP      = 0;

volatile uint8_t  cdc_bulkOUT_occupied = 0;

/*----------------------------------------------------------------------------
  Stream mode (Remex, see REMEX.md)

  In stream mode the bulk endpoints carry a plain byte stream. The USB IRQ
  only moves bytes: OUT packets go into cdc_rx_ring, IN packets are taken
  from cdc_tx_ring. The main loop consumes and produces with CDC_RxRead and
  CDC_TxWrite. Both rings are single-producer/single-consumer.

  OUT flow control: a packet that cannot be accepted yet is left unread in
  the endpoint (USB_OutPending), which NAKs the host until cdc_rx_pump reads
  it. This applies in all modes: stream mode holds packets while the ring is
  full, legacy mode while the legacy server is busy, and every mode while a
  reset is pending. Received data is never dropped, except while a BREAK is
  held (cdc_discard).
 *---------------------------------------------------------------------------*/
#define CDC_RX_RING_SIZE (512)           /* power of 2 */
#define CDC_TX_RING_SIZE (1024)          /* power of 2 */

/* the rings live in AHB RAM (NOLOAD: contents are undefined until reset) */
static uint8_t           cdc_rx_ring[CDC_RX_RING_SIZE] IN_AHBRAM;
static volatile uint32_t cdc_rx_head = 0;   /* written by the USB IRQ */
static volatile uint32_t cdc_rx_tail = 0;   /* written by the main loop */

static uint8_t           cdc_tx_ring[CDC_TX_RING_SIZE] IN_AHBRAM __attribute__ ((aligned(4)));
static volatile uint32_t cdc_tx_head = 0;   /* written by the main loop */
static volatile uint32_t cdc_tx_tail = 0;   /* written by the USB IRQ */
static uint32_t          cdc_tx_pkt[USB_CDC_BUFINSIZE / 4] IN_AHBRAM;

static volatile uint8_t  cdc_tx_busy  = 0;  /* an IN packet is in flight */
static volatile uint8_t  cdc_tx_zlp   = 0;  /* last packet was full size */
static volatile uint8_t  cdc_tx_flush = 0;  /* partial packets may be sent */

static volatile uint8_t  cdc_stream  = 0;   /* stream mode active */
static volatile uint8_t  cdc_discard = 0;   /* BREAK held: drop OUT data */
static volatile uint8_t  cdc_rx_held = 0;   /* an OUT packet was left unread */

CDC_LINE_CODING CDC_LineCoding  = {9600, 0, 0, 8};
unsigned short  CDC_SerialState = 0x0000;
unsigned short  CDC_DepInEmpty  = 1;                   // Data IN EP is empty

/*----------------------------------------------------------------------------
  We need a buffer for incomming data on USB port because USB receives
  much faster than  UART transmits
 *---------------------------------------------------------------------------*/
/* Buffer masks */
#define CDC_BUF_SIZE               (64)                // Output buffer in bytes (power 2)
                                                       // large enough for file transfer
#define CDC_BUF_MASK               (CDC_BUF_SIZE-1ul)

/* Buffer read / write macros */
#define CDC_BUF_RESET(cdcBuf)      (cdcBuf.rdIdx = cdcBuf.wrIdx = 0)
#define CDC_BUF_WR(cdcBuf, dataIn) (cdcBuf.data[CDC_BUF_MASK & cdcBuf.wrIdx++] = (dataIn))
#define CDC_BUF_RD(cdcBuf)         (cdcBuf.data[CDC_BUF_MASK & cdcBuf.rdIdx++])
#define CDC_BUF_EMPTY(cdcBuf)      (cdcBuf.rdIdx == cdcBuf.wrIdx)
#define CDC_BUF_FULL(cdcBuf)       (cdcBuf.rdIdx == cdcBuf.wrIdx+1)
#define CDC_BUF_COUNT(cdcBuf)      (CDC_BUF_MASK & (cdcBuf.wrIdx - cdcBuf.rdIdx))


// CDC output buffer
typedef struct __CDC_BUF_T {
  unsigned char data[CDC_BUF_SIZE];
  //unsigned int wrIdx;
  //unsigned int rdIdx;
  volatile unsigned int wrIdx;
  volatile unsigned int rdIdx;
} CDC_BUF_T;

CDC_BUF_T  CDC_OutBuf;                                 // buffer for all CDC Out data

static void cdc_rx_pump(void);
static void cdc_tx_try(void);

/*----------------------------------------------------------------------------
  read data from CDC_OutBuf
 *---------------------------------------------------------------------------*/
int CDC_RdOutBuf (char *buffer, const int *length) {
  int bytesToRead, bytesRead;

  /* Read *length bytes, block if *bytes are not avaialable	*/
  bytesToRead = *length;
  bytesToRead = (bytesToRead < (*length)) ? bytesToRead : (*length);
  bytesRead = bytesToRead;


  // ... add code to check for underrun

  while (bytesToRead--) {
    *buffer++ = CDC_BUF_RD(CDC_OutBuf);
  }
  return (bytesRead);
}

/*----------------------------------------------------------------------------
  write data to CDC_OutBuf
 *---------------------------------------------------------------------------*/
int CDC_WrOutBuf (const char *buffer, int *length) {
  int bytesToWrite, bytesWritten;

  // Write *length bytes
  bytesToWrite = *length;
  bytesWritten = bytesToWrite;


  // ... add code to check for overwrite

  while (bytesToWrite) {
      CDC_BUF_WR(CDC_OutBuf, *buffer++);           // Copy Data to buffer
      bytesToWrite--;
  }

  return (bytesWritten);
}

/*----------------------------------------------------------------------------
  check if character(s) are available at CDC_OutBuf
 *---------------------------------------------------------------------------*/
int CDC_OutBufAvailChar (int *availChar) {

  *availChar = CDC_BUF_COUNT(CDC_OutBuf);

  return (0);
}
/* end Buffer handling */


/*----------------------------------------------------------------------------
  CDC Initialisation
  Initializes the data structures and serial port
  Parameters:   None
  Return Value: None
 *---------------------------------------------------------------------------*/
void CDC_Init (char portNum ) {

  CDC_DepInEmpty  = 1;
  CDC_SerialState = CDC_GetSerialState();

  CDC_BUF_RESET(CDC_OutBuf);
  return;
}


/*----------------------------------------------------------------------------
  CDC SendEncapsulatedCommand Request Callback
  Called automatically on CDC SEND_ENCAPSULATED_COMMAND Request
  Parameters:   None                          (global SetupPacket and EP0Buf)
  Return Value: 1 - Success, 0 - Error
 *---------------------------------------------------------------------------*/
uint32_t CDC_SendEncapsulatedCommand (void) {

  return (1);
}


/*----------------------------------------------------------------------------
  CDC GetEncapsulatedResponse Request Callback
  Called automatically on CDC Get_ENCAPSULATED_RESPONSE Request
  Parameters:   None                          (global SetupPacket and EP0Buf)
  Return Value: 1 - Success, 0 - Error
 *---------------------------------------------------------------------------*/
uint32_t CDC_GetEncapsulatedResponse (void) {

  /* ... add code to handle request */
  return (1);
}


/*----------------------------------------------------------------------------
  CDC SetCommFeature Request Callback
  Called automatically on CDC Set_COMM_FATURE Request
  Parameters:   FeatureSelector
  Return Value: 1 - Success, 0 - Error
 *---------------------------------------------------------------------------*/
uint32_t CDC_SetCommFeature (unsigned short wFeatureSelector) {

  /* ... add code to handle request */
  return (1);
}


/*----------------------------------------------------------------------------
  CDC GetCommFeature Request Callback
  Called automatically on CDC Get_COMM_FATURE Request
  Parameters:   FeatureSelector
  Return Value: 1 - Success, 0 - Error
 *---------------------------------------------------------------------------*/
uint32_t CDC_GetCommFeature (unsigned short wFeatureSelector) {

  /* ... add code to handle request */
  return (1);
}


/*----------------------------------------------------------------------------
  CDC ClearCommFeature Request Callback
  Called automatically on CDC CLEAR_COMM_FATURE Request
  Parameters:   FeatureSelector
  Return Value: 1 - Success, 0 - Error
 *---------------------------------------------------------------------------*/
uint32_t CDC_ClearCommFeature (unsigned short wFeatureSelector) {

  /* ... add code to handle request */
  return (1);
}


/*----------------------------------------------------------------------------
  CDC SetLineCoding Request Callback
  Called automatically on CDC SET_LINE_CODING Request
  Parameters:   none                    (global SetupPacket and EP0Buf)
  Return Value: 1 - Success, 0 - Error
 *---------------------------------------------------------------------------*/
uint32_t CDC_SetLineCoding (void) {
  CDC_LineCoding.dwDTERate   =   (EP0Buf[0] <<  0)
                               | (EP0Buf[1] <<  8)
                               | (EP0Buf[2] << 16)
                               | (EP0Buf[3] << 24);
  CDC_LineCoding.bCharFormat =  EP0Buf[4];
  CDC_LineCoding.bParityType =  EP0Buf[5];
  CDC_LineCoding.bDataBits   =  EP0Buf[6];

  return (1);
}


/*----------------------------------------------------------------------------
  CDC GetLineCoding Request Callback
  Called automatically on CDC GET_LINE_CODING Request
  Parameters:   None                         (global SetupPacket and EP0Buf)
  Return Value: 1 - Success, 0 - Error
 *---------------------------------------------------------------------------*/
uint32_t CDC_GetLineCoding (void) {

  EP0Buf[0] = (CDC_LineCoding.dwDTERate >>  0) & 0xFF;
  EP0Buf[1] = (CDC_LineCoding.dwDTERate >>  8) & 0xFF;
  EP0Buf[2] = (CDC_LineCoding.dwDTERate >> 16) & 0xFF;
  EP0Buf[3] = (CDC_LineCoding.dwDTERate >> 24) & 0xFF;
  EP0Buf[4] =  CDC_LineCoding.bCharFormat;
  EP0Buf[5] =  CDC_LineCoding.bParityType;
  EP0Buf[6] =  CDC_LineCoding.bDataBits;

  return (1);
}


/*----------------------------------------------------------------------------
  CDC SetControlLineState Request Callback
  Called automatically on CDC SET_CONTROL_LINE_STATE Request
  Parameters:   ControlSignalBitmap
  Return Value: 1 - Success, 0 - Error
 *---------------------------------------------------------------------------*/
uint32_t CDC_SetControlLineState (unsigned short wControlSignalBitmap) {
  static unsigned short prev = 0;
  /* ... add code to handle request */

  // init USB state
  if ((wControlSignalBitmap ^ prev) & 0x1) {
    // a port open/close also ends a BREAK the host may have left asserted
    cdc_discard = 0;
    usbint_set_state(wControlSignalBitmap & 0x1);
  }

  prev = wControlSignalBitmap;

  return (1);
}


/*----------------------------------------------------------------------------
  CDC SendBreak Request Callback
  Called automatically on CDC Set_COMM_FATURE Request
  Parameters:   0xFFFF  start of Break
                0x0000  stop  of Break
                0x####  Duration of Break
  Return Value: 1 - Success, 0 - Error
 *---------------------------------------------------------------------------*/
uint32_t CDC_SendBreak (unsigned short wDurationOfBreak) {
  /* BREAK resets the whole USB interface (legacy and Remex protocol state).
     While the break is held, all received data is discarded; after it ends,
     received data is held (NAKed) until the main loop has done the reset. */
  if (wDurationOfBreak == 0xFFFF) {
    cdc_discard = 1;
    usbint_request_reset();
  } else if (wDurationOfBreak == 0x0000) {
    cdc_discard = 0;
  } else {
    usbint_request_reset();
  }
  return (1);
}


//saturnu
void CDC_block_conf (void) {

  cdc_bulkIN_count    = 0;
  cdc_bulkIN_ptr      = NULL;
  cdc_bulkIN_occupied = 0;
  cdc_bulkIN_ZLP      = 0;

  /* the endpoints were just (re)configured: nothing is in flight */
  cdc_tx_busy = 0;
  cdc_discard = 0;
  usbint_request_reset();
}


void CDC_block_init(uint8_t *buffer, uint32_t send_size) {
    cdc_bulkIN_occupied = 1;                 // fill the context
    cdc_bulkIN_ptr   = buffer;
    cdc_bulkIN_count = send_size;
    //cdc_bulkIN_ZLP   = 0;
}

//sautrnu
//send data with this function
uint32_t CDC_block_send( uint8_t *buffer, uint32_t send_size )
{
  DBG_USBHW printf("CDC_block_send(%p, %ld) cdc_bulkIN_occupied=%d\n", buffer, send_size, cdc_bulkIN_occupied);
  if ( !cdc_bulkIN_occupied ) {                 // The bulk IN endpoint is not busy
    CDC_block_init(buffer, send_size);

    USB_DisableIRQ();

    // *interrupt
    while ( !Endpoint_IsINReady() ) {	/*-- Wait until ready --*/
      delay_ms(1);
    }

    // *interrupt
    CDC_BulkIn();
    USB_EnableIRQ();
    return 1;
  }
  return -1;
}

int CDC_BulkIn_occupied(void) {
  return cdc_bulkIN_occupied;
}

/*----------------------------------------------------------------------------
  CDC_BulkIn call on DataIn Request
  Parameters:   none
  Return Value: none
  *---------------------------------------------------------------------------*/

extern volatile enum usbint_server_state_e server_state;
void CDC_BulkIn(void) {
  int numBytesSend;

  if (cdc_stream) {
    cdc_tx_busy = 0;
    cdc_tx_try();
    return;
  }

  //    printf("called CDC_BulkIn\n");                                                     // split into packets

  // *interrupt
  // fill the buffer if it's empty
  //usbint_handler();

  //if less actual rest of bytes else full buffer size
  numBytesSend = (cdc_bulkIN_count < USB_CDC_BUFINSIZE) ? cdc_bulkIN_count : USB_CDC_BUFINSIZE;
  DBG_USBHW printf("CDC_BulkIN cdc_count=%ld numBytesSend=%d cdc_ZLP=%d\n", cdc_bulkIN_count, numBytesSend, cdc_bulkIN_ZLP);

  //if there are still bytes to send __OR__ (if there are non bytes to send __AND__ the ZLP is still missing)
  if ( numBytesSend || ((numBytesSend == 0) && cdc_bulkIN_ZLP) ) {

    USB_WriteEP (CDC_DEP_IN, (uint8_t*)cdc_bulkIN_ptr, numBytesSend);  // send over USB

    //USB_ClearEPBuf(CDC_DEP_IN);

    cdc_bulkIN_count -= numBytesSend;
    cdc_bulkIN_ptr   += numBytesSend;
    cdc_bulkIN_ZLP   = (numBytesSend == USB_CDC_BUFINSIZE);
    if ((!cdc_bulkIN_count) && (!cdc_bulkIN_ZLP))
        cdc_bulkIN_occupied = 0;
  } else {
    cdc_bulkIN_occupied = 0;
  }

  // fill send buffer if it's available
  if (!cdc_bulkIN_count && usbint_server_dat()) usbint_handler_dat();
}


/*
  void CDC_BulkIn(void) {
  int numBytesRead;

  // TODO read print buffer
  //uart_putc('Y');
  //call usb_fkt get data read endpoint

  NVIC_DisableIRQ(USB_IRQn);
  numBytesRead = read_usbbuffer(&BulkBufIn[0]);
  //  numBytesRead = ser_Read ((char *)&BulkBufIn[0], &numBytesAvail);

  // send over USB

  if (numBytesRead > 0) {

  //evtl. use better solution from here
  //http://www.lpcware.com/content/forum/usb-cdc-maximum-bandwidth



  USB_WriteEP (CDC_DEP_IN, &BulkBufIn[0], numBytesRead);


  }
  else {
  CDC_DepInEmpty = 1;
  }
  NVIC_EnableIRQ(USB_IRQn);


  return;
  }
*/

/*----------------------------------------------------------------------------
  CDC_BulkOut call on DataOut Request
  Parameters:   none
  Return Value: none
 *---------------------------------------------------------------------------*/
void CDC_BulkOut(void) {
  cdc_rx_pump();
}


/*----------------------------------------------------------------------------
  Get the SERIAL_STATE as defined in usbcdc11.pdf, 6.3.5, Table 69.
  Parameters:   none
  Return Value: SerialState as defined in usbcdc11.pdf
 *---------------------------------------------------------------------------*/
unsigned short CDC_GetSerialState (void) {
  unsigned short temp;

  CDC_SerialState = 0;
  temp = 0;
  if (temp & 0x8000)  CDC_SerialState |= CDC_SERIAL_STATE_RX_CARRIER;
  if (temp & 0x2000)  CDC_SerialState |= CDC_SERIAL_STATE_TX_CARRIER;
  if (temp & 0x0010)  CDC_SerialState |= CDC_SERIAL_STATE_BREAK;
  if (temp & 0x4000)  CDC_SerialState |= CDC_SERIAL_STATE_RING;
  if (temp & 0x0008)  CDC_SerialState |= CDC_SERIAL_STATE_FRAMING;
  if (temp & 0x0004)  CDC_SerialState |= CDC_SERIAL_STATE_PARITY;
  if (temp & 0x0002)  CDC_SerialState |= CDC_SERIAL_STATE_OVERRUN;

  return (CDC_SerialState);
}


/*----------------------------------------------------------------------------
  Send the SERIAL_STATE notification as defined in usbcdc11.pdf, 6.3.5.
 *---------------------------------------------------------------------------*/
void CDC_NotificationIn (void) {

  NotificationBuf[0] = 0xA1;                           // bmRequestType
  NotificationBuf[1] = CDC_NOTIFICATION_SERIAL_STATE;  // bNotification (SERIAL_STATE)
  NotificationBuf[2] = 0x00;                           // wValue
  NotificationBuf[3] = 0x00;
  NotificationBuf[4] = 0x00;                           // wIndex (Interface #, LSB first)
  NotificationBuf[5] = 0x00;
  NotificationBuf[6] = 0x02;                           // wLength (Data length = 2 bytes, LSB first)
  NotificationBuf[7] = 0x00;
  NotificationBuf[8] = (CDC_SerialState >>  0) & 0xFF; // UART State Bitmap (16bits, LSB first)
  NotificationBuf[9] = (CDC_SerialState >>  8) & 0xFF;

  USB_WriteEP (CDC_CEP_IN, &NotificationBuf[0], 10);   // send notification
  return;
}


/*----------------------------------------------------------------------------
  OUT data pump. Reads received packets while they can be accepted and leaves
  the rest unread (the host is NAKed). Runs in the USB IRQ on every OUT event
  and from CDC_Poll with the USB IRQ disabled.
 *---------------------------------------------------------------------------*/
static void cdc_rx_pump(void) {
  uint32_t n, i, head;

  while (USB_OutPending(CDC_DEP_OUT)) {
    if (cdc_discard) {
      USB_ReadEP(CDC_DEP_OUT, BulkBufOut);
      continue;
    }
    // hold everything until the main loop has completed the reset
    if (usbint_reset_pending()) break;

    if (cdc_stream) {
      head = cdc_rx_head;
      if (CDC_RX_RING_SIZE - (head - cdc_rx_tail) < USB_CDC_BUFOUTSIZE) break;
      n = USB_ReadEP(CDC_DEP_OUT, BulkBufOut);
      for (i = 0; i < n; i++) {
        cdc_rx_ring[(head + i) & (CDC_RX_RING_SIZE - 1)] = BulkBufOut[i];
      }
      cdc_rx_head = head + n;
    } else {
      if (usbint_server_busy()) break;
      n = USB_ReadEP(CDC_DEP_OUT, BulkBufOut);
      usbint_recv_flit(BulkBufOut, n);
    }
  }
  cdc_rx_held = USB_OutPending(CDC_DEP_OUT) ? 1 : 0;
  USB_OutArm(CDC_DEP_OUT);
}

/*----------------------------------------------------------------------------
  IN data pump (stream mode). Sends the next packet if the endpoint is idle:
  a full packet whenever 64 bytes are queued, a partial packet or the
  terminating zero-length packet only when a flush was requested.
  Runs in the USB IRQ on every IN event and with the USB IRQ disabled.
 *---------------------------------------------------------------------------*/
static void cdc_tx_try(void) {
  uint32_t tail, avail, n, i;
  uint8_t *pkt = (uint8_t *)cdc_tx_pkt;

  if (!cdc_stream || cdc_tx_busy) return;

  tail  = cdc_tx_tail;
  avail = cdc_tx_head - tail;
  if (avail >= USB_CDC_BUFINSIZE || (avail && cdc_tx_flush)) {
    uint32_t off = tail & (CDC_TX_RING_SIZE - 1);
    uint8_t *src;
    n = (avail < USB_CDC_BUFINSIZE) ? avail : USB_CDC_BUFINSIZE;
    if (off + n <= CDC_TX_RING_SIZE) {
      // USB_WriteEP copies into the endpoint before it returns, so the
      // packet can go straight from the ring
      src = &cdc_tx_ring[off];
    } else {
      for (i = 0; i < n; i++) {
        pkt[i] = cdc_tx_ring[(tail + i) & (CDC_TX_RING_SIZE - 1)];
      }
      src = pkt;
    }
    cdc_tx_zlp  = (n == USB_CDC_BUFINSIZE);
    cdc_tx_busy = 1;
    USB_WriteEP(CDC_DEP_IN, src, n);
    cdc_tx_tail = tail + n;
  } else if (!avail && cdc_tx_flush) {
    if (cdc_tx_zlp) {
      // end the host's transfer after a full-size packet
      cdc_tx_zlp  = 0;
      cdc_tx_busy = 1;
      USB_WriteEP(CDC_DEP_IN, pkt, 0);
    } else {
      cdc_tx_flush = 0;
    }
  }
}

/* Service the endpoints from the main loop: read held OUT packets that can be
   accepted now and start an IN packet if one is due. Does nothing while the
   USB IRQ is disabled by the legacy protocol code. */
void CDC_Poll(void) {
  if (!cdc_rx_held && !cdc_stream) return;
  if (!USB_IRQEnabled()) return;
  USB_DisableIRQ();
  cdc_rx_pump();
  cdc_tx_try();
  USB_EnableIRQ();
}

/* Empty both stream rings. Call with the USB IRQ disabled. A packet already
   in flight on the IN endpoint is not recalled. */
void CDC_StreamReset(void) {
  cdc_rx_head = cdc_rx_tail = 0;
  cdc_tx_head = cdc_tx_tail = 0;
  cdc_tx_zlp = 0;
  cdc_tx_flush = 0;
}

/* Switch between legacy block mode and stream mode, and empty the rings.
   Call with the USB IRQ disabled. An IN packet in flight is handed over to the
   new mode so its completion is accounted for. */
void CDC_StreamMode(uint8_t on) {
  if (on && !cdc_stream) {
    cdc_tx_busy = cdc_bulkIN_occupied;
    cdc_bulkIN_occupied = 0;
  } else if (!on && cdc_stream) {
    cdc_bulkIN_occupied = cdc_tx_busy;
    cdc_tx_busy = 0;
  }
  cdc_bulkIN_count = 0;
  cdc_bulkIN_ZLP = 0;
  CDC_StreamReset();
  cdc_stream = on;
}

uint32_t CDC_RxAvail(void) {
  return cdc_rx_head - cdc_rx_tail;
}

/* Read up to n received bytes; returns the number read. */
uint32_t CDC_RxRead(uint8_t *dst, uint32_t n) {
  uint32_t tail = cdc_rx_tail;
  uint32_t avail = cdc_rx_head - tail;
  uint32_t i;
  if (n > avail) n = avail;
  for (i = 0; i < n; i++) {
    dst[i] = cdc_rx_ring[(tail + i) & (CDC_RX_RING_SIZE - 1)];
  }
  cdc_rx_tail = tail + n;
  return n;
}

uint32_t CDC_TxFree(void) {
  return CDC_TX_RING_SIZE - (cdc_tx_head - cdc_tx_tail);
}

uint32_t CDC_TxSize(void) {
  return CDC_TX_RING_SIZE;
}

/* Queue up to n bytes for sending; returns the number queued. */
uint32_t CDC_TxWrite(const uint8_t *src, uint32_t n) {
  uint32_t head = cdc_tx_head;
  uint32_t space = CDC_TX_RING_SIZE - (head - cdc_tx_tail);
  uint32_t i;
  if (n > space) n = space;
  for (i = 0; i < n; i++) {
    cdc_tx_ring[(head + i) & (CDC_TX_RING_SIZE - 1)] = src[i];
  }
  cdc_tx_head = head + n;
  // start sending as soon as a full packet is queued
  if (!cdc_tx_busy && (head + n - cdc_tx_tail) >= USB_CDC_BUFINSIZE) CDC_Poll();
  return n;
}

/* Contiguous free space at the head of the transmit ring, for filling in
   place (then CDC_TxCommit). Returns the space and its size in *n, or n = 0
   if it is smaller than min(want, CDC_TX_MIN_RESERVE) and could grow by
   waiting: a space cut short by the end of the ring is always returned. */
#define CDC_TX_MIN_RESERVE (256)
uint8_t *CDC_TxReserve(uint32_t want, uint32_t *n) {
  uint32_t head = cdc_tx_head;
  uint32_t off = head & (CDC_TX_RING_SIZE - 1);
  uint32_t space = CDC_TX_RING_SIZE - (head - cdc_tx_tail);
  uint32_t contig = CDC_TX_RING_SIZE - off;
  uint32_t min = want < CDC_TX_MIN_RESERVE ? want : CDC_TX_MIN_RESERVE;
  uint32_t got = space < contig ? space : contig;
  if (got > want) got = want;
  if (got < min && got < contig) got = 0;
  *n = got;
  return &cdc_tx_ring[off];
}

/* Queue n bytes written in place at the space CDC_TxReserve returned. */
void CDC_TxCommit(uint32_t n) {
  uint32_t head = cdc_tx_head + n;
  __asm__ volatile ("" ::: "memory");
  cdc_tx_head = head;
  // start sending as soon as a full packet is queued
  if (!cdc_tx_busy && (head - cdc_tx_tail) >= USB_CDC_BUFINSIZE) CDC_Poll();
}

/* Allow the queued bytes to go out in a partial packet. */
void CDC_TxFlush(void) {
  cdc_tx_flush = 1;
  CDC_Poll();
}

/* Nothing queued and nothing in flight. */
uint32_t CDC_TxIdle(void) {
  return (cdc_tx_head == cdc_tx_tail) && !cdc_tx_busy;
}
