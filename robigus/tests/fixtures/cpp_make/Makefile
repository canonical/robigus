PKG_CONFIG ?= pkg-config
CFLAGS := $(shell $(PKG_CONFIG) --cflags 'zlib >= 1.2')
LDFLAGS := $(shell pkg-config --libs zlib)
LDLIBS := -lm -lpthread

app: src/main.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS) $(LDLIBS)
