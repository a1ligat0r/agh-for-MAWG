CC ?= cc
CFLAGS ?= -O2
VERSION ?= dev
WARN = -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Wshadow -Wformat=2 -Wstrict-prototypes -Wmissing-prototypes -Wundef
LDFLAGS ?=
LDLIBS = -pthread
SRC = src/main.c src/json.c src/state.c src/subnets.c src/http.c
OBJ = $(SRC:.c=.o)
all: build/agh-for-mawg
build/agh-for-mawg: $(OBJ)
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) -DAGH_MAWG_VERSION='"$(VERSION)"' $(LDFLAGS) -o $@ $(OBJ) $(LDLIBS)
%.o: %.c
	$(CC) $(CFLAGS) $(WARN) -Isrc -DAGH_MAWG_VERSION='"$(VERSION)"' -c $< -o $@
build/test_json: tests/test_json.c src/json.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) -Isrc -o $@ $^

build/test_subnets: tests/test_subnets.c src/subnets.c src/state.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) -Isrc -o $@ $^

build/test_state: tests/test_state.c src/state.c
	@mkdir -p build
	$(CC) $(CFLAGS) $(WARN) -Isrc -o $@ $^

test: all build/test_state build/test_json build/test_subnets
	sh ./tests/smoke.sh
	./build/test_state
	./build/test_json
	./build/test_subnets
clean:
	rm -f $(OBJ)
	rm -rf build
.PHONY: all test clean
