CC ?= cc
CFLAGS ?= -Wall -Wextra -O2
TARGET_DIR ?= ../../target/release
UNAME_S := $(shell uname -s 2>/dev/null || echo Windows)

ifeq ($(UNAME_S),Darwin)
    RPATH_FLAG = -Wl,-rpath,@executable_path/$(TARGET_DIR)
    LDFLAGS = -L$(TARGET_DIR) -lhashwatch_core $(RPATH_FLAG)
else ifeq ($(UNAME_S),Linux)
    RPATH_FLAG = -Wl,-rpath,'$$ORIGIN/$(TARGET_DIR)'
    LDFLAGS = -L$(TARGET_DIR) -lhashwatch_core $(RPATH_FLAG) -lpthread -ldl -lm
else
    LDFLAGS = -L$(TARGET_DIR) -lhashwatch_core
endif

.PHONY: all header run clean

all: main

header:
	cargo build --manifest-path ../../crates/hashwatch-core/Cargo.toml --features cbindgen

main: main.c hashwatch.h
	cargo build --release --manifest-path ../../crates/hashwatch-core/Cargo.toml --features ffi
	$(CC) $(CFLAGS) -I. main.c -o main $(LDFLAGS)

run: main
	./main .

clean:
	rm -f main main.exe main.obj hashwatch_core.dll
