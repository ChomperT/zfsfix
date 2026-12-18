CC = /usr/bin/clang
CFLAGS = -std=gnu11 -O2 -Wall -Wextra -pthread -I/usr/local/include
LDFLAGS = -L/usr/local/lib -Wl,-rpath,/usr/local/lib -llz4 -lzstd -lz -lcrypto -pthread

SRCS = main.c zfs_crypto.c zfs_nvlist.c zfs_io.c zfs_scan.c zfs_ggate.c zfs_fs.c
OBJS = $(SRCS:.c=.o)
TARGET = zfsfix

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c zfs_ondisk.h
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJS) $(TARGET)

.PHONY: all clean
