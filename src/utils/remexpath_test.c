/* remexpath_test.c: host-side driver for the Remex path decoder (remexpath.c).

   Reads lines "MAX_PATH HEX" from stdin, where HEX is a path's bytes, and
   writes for each "ok HEX" with the decoded CP1252 bytes, or "bad".
   remexpath_test.py runs it against utils/remex_paths.json:

     make -C src/utils remexpath_test && python3 src/utils/remexpath_test.py
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../remexpath.h"

static char line[200000];

int main(void) {
  static uint8_t path[65536];
  static char out[65536];
  while (fgets(line, sizeof(line), stdin)) {
    char *hex = strchr(line, ' ');
    unsigned max_path = (unsigned)strtoul(line, NULL, 10);
    size_t n = 0;
    struct remex_path_dec d;
    if (!hex) return 1;
    for (hex++; hex[0] && hex[1] && hex[0] != '\n'; hex += 2) {
      unsigned b;
      sscanf(hex, "%2x", &b);
      path[n++] = (uint8_t)b;
    }
    remex_path_begin(&d, out, (uint16_t)max_path);
    // feed in uneven pieces, as the receive ring delivers them
    for (size_t i = 0; i < n; i += 3) {
      remex_path_feed(&d, path + i, (uint16_t)(n - i < 3 ? n - i : 3));
    }
    if (remex_path_end(&d)) {
      printf("bad\n");
      continue;
    }
    printf("ok ");
    for (size_t i = 0; out[i]; i++) printf("%02x", (uint8_t)out[i]);
    printf("\n");
  }
  return 0;
}
