# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 dere3046

CC := clang
LD := ld.lld
OBJCOPY := llvm-objcopy
READELF := llvm-readelf
NM := llvm-nm
PYTHON := python3

CFLAGS := --target=aarch64-linux-gnu -O2 -ffreestanding -nostdlib -fno-builtin \
	  -fno-stack-protector -mbranch-protection=none -fPIE -fvisibility=hidden \
	  -fno-jump-tables -mgeneral-regs-only -mcmodel=small -Wall -Wextra \
	  -Wno-unused-parameter -I..

OBJS := guest_entry.o su_mem.o up_ucount.o up_idmap.o up_key.o \
	up_user_namespace.o up_capability.o up_ns_owner.o guest_dispatch.o
BLOB_H := ../subuns_guest_blob.h

all: $(BLOB_H)

guest_entry.o: guest_entry.S
	$(CC) $(CFLAGS) -c -o $@ $<

su_mem.o: su_mem.c su_mem.h guest_shim.h ../subuns_abi.h
	$(CC) $(CFLAGS) -c -o $@ $<

up_ucount.o: up_ucount.c su_mem.h guest_shim.h ../subuns_abi.h
	$(CC) $(CFLAGS) -c -o $@ $<

up_idmap.o: up_idmap.c su_mem.h guest_shim.h ../subuns_abi.h
	$(CC) $(CFLAGS) -c -o $@ $<

up_key.o: up_key.c su_mem.h guest_shim.h ../subuns_abi.h
	$(CC) $(CFLAGS) -c -o $@ $<

up_user_namespace.o: up_user_namespace.c su_mem.h guest_shim.h ../subuns_abi.h
	$(CC) $(CFLAGS) -c -o $@ $<

up_capability.o: up_capability.c guest_shim.h ../subuns_abi.h
	$(CC) $(CFLAGS) -c -o $@ $<

up_ns_owner.o: up_ns_owner.c guest_shim.h ../subuns_abi.h
	$(CC) $(CFLAGS) -c -o $@ $<

guest_dispatch.o: guest_dispatch.c guest_shim.h ../subuns_abi.h
	$(CC) $(CFLAGS) -c -o $@ $<

guest.elf: $(OBJS) guest.ld
	$(LD) -T guest.ld -o $@ $(OBJS)
	@rel=$$($(READELF) -r $@ | grep -c "R_AARCH64_" || true); \
	got=$$($(READELF) -S $@ | grep -c " \.got" || true); \
	undef=$$($(NM) -u $@ | grep -c . || true); \
	entry=$$($(NM) $@ | awk '$$3 == "guest_ctl_entry" { print $$1 }'); \
	echo "guest.elf relocations: $$rel got_sections: $$got undef: $$undef ctl_entry: 0x$$entry"; \
	test "$$rel" -eq 0 && test "$$got" -eq 0 && test "$$undef" -eq 0; \
	test "$$entry" = "0000000000000400"

guest.bin: guest.elf
	$(OBJCOPY) -O binary $< $@
	@ls -lh $@

$(BLOB_H): guest.bin
	@$(PYTHON) -c 'data = open("guest.bin", "rb").read(); lines = ["// SPDX-License-Identifier: GPL-2.0-only", "/*", " * Copyright (C) 2026 dere3046", " */", "", "#ifndef SUBUNS_GUEST_BLOB_H", "#define SUBUNS_GUEST_BLOB_H", "", "static const unsigned char subuns_guest_bin[] = {"] + ["\t" + ", ".join("0x%02x" % b for b in data[i:i+12]) + "," for i in range(0, len(data), 12)] + ["};", "", "static const unsigned long subuns_guest_bin_len = %dUL;" % len(data), "", "#endif", ""]; open("$(BLOB_H)", "w").write("\n".join(lines))'

clean:
	rm -f $(OBJS) guest.elf guest.bin $(BLOB_H)
