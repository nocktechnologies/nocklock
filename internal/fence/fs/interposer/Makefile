.PHONY: build clean FORCE

CC ?= gcc
# VERSION is written into the library; nocklock refuses a library whose version
# is not its own. Empty when not given.
VERSION ?=
CFLAGS := -shared -fPIC -Wall -Wextra -Werror -O2 -DNOCKLOCK_VERSION='"$(VERSION)"'
LDFLAGS := -ldl -lpthread
TARGET := libfence_fs.so
SRC := libfence_fs.c

build: $(TARGET)

# FORCE: a changed VERSION must rebuild the library, not keep the old one.
$(TARGET): $(SRC) FORCE
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

FORCE:

clean:
	rm -f $(TARGET)
