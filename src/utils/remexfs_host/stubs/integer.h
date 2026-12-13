/* FatFs integer types with the firmware's (32-bit ARM) widths on a 64-bit host */
#ifndef _INTEGER
#define _INTEGER
#include <stdint.h>
typedef int             INT;
typedef unsigned int    UINT;
typedef char            CHAR;
typedef unsigned char   UCHAR;
typedef unsigned char   BYTE;
typedef short           SHORT;
typedef unsigned short  USHORT;
typedef unsigned short  WORD;
typedef unsigned short  WCHAR;
typedef int32_t         LONG;
typedef uint32_t        ULONG;
typedef uint32_t        DWORD;
#endif
