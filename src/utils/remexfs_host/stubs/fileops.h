/* remexfs_host: the part of the firmware's fileops.h that remexfs.c uses
   (the $07 boot check), on the host's FatFs. Defined in harness.c. */
#ifndef FILEOPS_H
#define FILEOPS_H
#include <stdint.h>
#include "ff.h"
extern FRESULT file_res;
void file_open(const uint8_t *filename, BYTE flags);
void file_close(void);
#endif
