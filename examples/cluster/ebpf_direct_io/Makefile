CLANG ?= clang
CC ?= cc
SDK_C ?= ../../../sdk/c
OUT_DIR ?= .

.PHONY: all clean

all: $(OUT_DIR)/direct_io_guard.bpf.o $(OUT_DIR)/direct_io_service

$(OUT_DIR)/direct_io_guard.bpf.o: direct_io_guard.bpf.c $(SDK_C)/falsim-bpf.h
	$(CLANG) -O2 -g -target bpf -I $(SDK_C) -c $< -o $@

$(OUT_DIR)/direct_io_service: direct_io_service.c $(SDK_C)/falsim.h
	$(CC) -static -O2 -Wall -Wextra -Werror -I $(SDK_C) $< -o $@

clean:
	rm -f $(OUT_DIR)/direct_io_guard.bpf.o $(OUT_DIR)/direct_io_service
