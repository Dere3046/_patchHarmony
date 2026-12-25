#!/usr/bin/env sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Strip DWARF debug sections (.debug_* and their .rela.debug_*) from built
# arm64 .ko modules while preserving .symtab, .strtab, .BTF, .modinfo,
# .note.gnu.build-id, and all runtime relocations.

set -eu
export LC_ALL=C

if [ "$#" -lt 1 ]; then
	echo "usage: $0 <module.ko>..." >&2
	exit 2
fi

READELF_BIN=""
if [ -n "${READELF:-}" ] && command -v "$READELF" >/dev/null 2>&1; then
	READELF_BIN=$READELF
elif command -v readelf >/dev/null 2>&1; then
	READELF_BIN=readelf
elif command -v llvm-readelf >/dev/null 2>&1; then
	READELF_BIN=llvm-readelf
elif command -v aarch64-linux-gnu-readelf >/dev/null 2>&1; then
	READELF_BIN=aarch64-linux-gnu-readelf
fi

STRIP_BIN=""
resolve_strip() {
	if [ -n "$STRIP_BIN" ]; then
		return 0
	fi
	if [ -n "${STRIP:-}" ]; then
		if ! command -v "$STRIP" >/dev/null 2>&1; then
			echo "strip-ko: STRIP='$STRIP' not found" >&2
			exit 1
		fi
		STRIP_BIN=$STRIP
	elif command -v llvm-strip >/dev/null 2>&1; then
		STRIP_BIN=llvm-strip
	elif command -v aarch64-linux-gnu-strip >/dev/null 2>&1; then
		STRIP_BIN=aarch64-linux-gnu-strip
	elif [ "$(uname -m)" = "aarch64" ] && command -v strip >/dev/null 2>&1; then
		STRIP_BIN=strip
	else
		echo "strip-ko: no llvm-strip or aarch64-linux-gnu-strip found" >&2
		exit 1
	fi
}

for ko in "$@"; do
	if [ ! -f "$ko" ]; then
		echo "ERROR: $ko: file not found" >&2
		exit 1
	fi
	if [ -n "$READELF_BIN" ] && ! "$READELF_BIN" -W -S "$ko" 2>/dev/null | grep -q '\.debug_'; then
		printf 'strip-ko: %s already stripped\n' "$ko"
		continue
	fi
	resolve_strip
	before=$(wc -c < "$ko")
	"$STRIP_BIN" --strip-debug "$ko"
	after=$(wc -c < "$ko")
	printf 'strip-ko: %s %s -> %s bytes\n' "$ko" "$before" "$after"
done
