PS5_PAYLOAD_SDK ?= /opt/ps5-payload-sdk
CC := $(PS5_PAYLOAD_SDK)/bin/prospero-clang

all: mmr_install.elf

mmr_install.elf: install.c ; $(CC) -O2 -Wall -o $@ $<

clean: ; rm -f mmr_install.elf
