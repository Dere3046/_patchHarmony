#!/usr/bin/env sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Audit built arm64 .ko modules for OBJECT symbols targeted by direct branch
# relocations (R_AARCH64_CALL26 / R_AARCH64_JUMP26). Matches by exact ELF
# symbol-table index (r_info >> 32) to catch data/function-pointer symbols
# misdeclared as functions across translation units without false positives
# from unrelated local symbols sharing a name.

set -eu

if [ "$#" -lt 1 ]; then
	echo "usage: $0 <module.ko>..." >&2
	exit 2
fi

if command -v readelf >/dev/null 2>&1; then
	READELF=readelf
elif command -v llvm-readelf >/dev/null 2>&1; then
	READELF=llvm-readelf
else
	echo "audit-ko-relocs: neither readelf nor llvm-readelf found" >&2
	exit 1
fi

checked=0
failed=0
symraw=$(mktemp)
relraw=$(mktemp)
trap 'rm -f "$symraw" "$relraw"' EXIT HUP INT TERM

for ko in "$@"; do
	[ -f "$ko" ] || continue
	checked=$((checked + 1))

	if ! "$READELF" -sW "$ko" > "$symraw" 2>/dev/null; then
		echo "ERROR: $ko: $READELF -sW failed" >&2
		failed=1
		continue
	fi
	if ! "$READELF" -rW "$ko" > "$relraw" 2>/dev/null; then
		echo "ERROR: $ko: $READELF -rW failed" >&2
		failed=1
		continue
	fi

	bad=$(awk '
		function hex2dec(h,    i, c, v, n) {
			n = 0
			h = tolower(h)
			for (i = 1; i <= length(h); i++) {
				c = substr(h, i, 1)
				v = index("0123456789abcdef", c) - 1
				if (v < 0)
					return -1
				n = n * 16 + v
			}
			return n
		}
		NR == FNR {
			if ($1 ~ /^[0-9]+:$/ && $4 == "OBJECT") {
				idx = $1
				sub(/:$/, "", idx)
				name = ($8 != "") ? $8 : "<unnamed>"
				sub(/@.*/, "", name)
				obj[idx + 0] = name " (" $5 ")"
			}
			next
		}
		($3 == "R_AARCH64_CALL26" || $3 == "R_AARCH64_JUMP26") && length($2) > 8 {
			symhex = substr($2, 1, length($2) - 8)
			idx = hex2dec(symhex)
			if (idx >= 0 && (idx in obj) && !seen[idx]++)
				print obj[idx] " via " $3
		}
	' "$symraw" "$relraw")

	if [ -n "$bad" ]; then
		echo "ERROR: $ko branches to OBJECT symbol(s):" >&2
		printf '%s\n' "$bad" | sed 's/^/  - /' >&2
		failed=1
	fi
done

if [ "$checked" -eq 0 ]; then
	echo "audit-ko-relocs: no .ko files matched" >&2
	exit 1
fi

if [ "$failed" -ne 0 ]; then
	exit 1
fi

echo "audit-ko-relocs: $checked module(s) clean"
