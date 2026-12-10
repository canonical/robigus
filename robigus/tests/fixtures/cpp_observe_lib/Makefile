CC ?= cc
CFLAGS ?= -O2 -Wall
-include config.mk

all: libobs_calc.so.1 obs_runner

libobs_calc.so.1: src/calc.c include/obs_calc.h
	$(CC) $(CFLAGS) -shared -fPIC -Iinclude -Wl,-soname,libobs_calc.so.1 src/calc.c -lm -o libobs_calc.so.1
	ln -sf libobs_calc.so.1 libobs_calc.so

obs_runner: src/main.c libobs_calc.so.1
	$(CC) $(CFLAGS) -Iinclude src/main.c -L. -lobs_calc -Wl,-rpath,'$$ORIGIN' -o obs_runner
