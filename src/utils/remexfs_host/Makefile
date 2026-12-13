# Host build of the firmware's Remex filesystem code (remexfs.c, remexpath.c)
# with its FatFs (ff.c), serving a FAT image over Remex on TCP. See README.

CC ?= cc
SRC = ../..
FW_FILES = ff.c ff.h ffconf.h diskio.h ccsbcs.c crc32.c crc32.h \
           remexfs.c remexfs.h remexpath.c remexpath.h remex_int.h

all: remexfs_host

# copied next to the stubs, so that their includes find the stubs first
obj/.copied: $(addprefix $(SRC)/,$(FW_FILES)) $(wildcard stubs/*.h)
	mkdir -p obj/inc
	cp $(addprefix $(SRC)/,$(FW_FILES)) stubs/*.h obj/
	# f_mkfs, to format a fresh image (remexfs_host --format)
	sed -e 's/^\(#define[[:space:]]*_USE_MKFS[[:space:]]*\)0/\11/' $(SRC)/ffconf.h > obj/ffconf.h
	touch $@

remexfs_host: harness.c obj/.copied
	$(CC) -Wall -Wno-unused-function -g -Iobj -Iobj/inc -o $@ harness.c \
	  obj/ff.c obj/ccsbcs.c obj/crc32.c obj/remexfs.c obj/remexpath.c

clean:
	rm -rf obj remexfs_host

.PHONY: all clean
