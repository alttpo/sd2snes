
CC = gcc
CFLAGS = -Wall -Wstrict-prototypes -Werror

all: lpcchksum genhdr

genhdr: genhdr.o
	$(CC) $(CFLAGS) $^ --output $@

lpcchksum: lpcchksum.o
	$(CC) $(CFLAGS) $^ --output $@

%.o: %.c
	$(CC) -c $(CFLAGS) $< -o $@

# host test of the Remex path decoder; see remexpath_test.py
remexpath_test: remexpath_test.c ../remexpath.c ../ccsbcs.c
	$(CC) -Wall -Werror -I.. -I../lpc175x $^ --output $@

clean:
	rm -f remexpath_test
	rm -f genhdr.o genhdr
	rm -f lpcchksum.o lpcchksum

