#!/usr/bin/env sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Audit built arm64 .ko modules for OBJECT/COMMON symbols targeted by direct
# branch relocations (R_AARCH64_CALL26 / R_AARCH64_JUMP26). Matches by exact
# ELF .symtab index (r_info >> 32) to catch data/function-pointer symbols
# misdeclared as functions across translation units without false positives
# from unrelated local symbols sharing a name.

set -eu

if [ "$#" -lt 1 ]; then
	echo "usage: $0 <module.ko>..." >&2
	exit 2
fi

if [ -n "${READELF:-}" ]; then
	if ! command -v "$READELF" >/dev/null 2>&1; then
		echo "audit-ko-relocs: READELF='$READELF' not found" >&2
		exit 1
	fi
elif command -v readelf >/dev/null 2>&1; then
	READELF=readelf
elif command -v llvm-readelf >/dev/null 2>&1; then
	READELF=llvm-readelf
elif command -v aarch64-linux-gnu-readelf >/dev/null 2>&1; then
	READELF=aarch64-linux-gnu-readelf
else
	echo "audit-ko-relocs: no readelf/llvm-readelf found" >&2
	exit 1
fi

checked=0
failed=0
symraw=$(mktemp)
relraw=$(mktemp)
trap 'rm -f "$symraw" "$relraw"' EXIT HUP INT TERM

for ko in "$@"; do
	if [ ! -f "$ko" ]; then
		echo "ERROR: $ko: file not found" >&2
		failed=1
		continue
	fi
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

	set +e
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
		FILENAME == ARGV[1] {
			if ($0 ~ /^Symbol table /) {
				in_symtab = ($0 ~ /^Symbol table '\''\.symtab'\''/)
				if (in_symtab)
					saw_symtab = 1
				next
			}
			if (!in_symtab)
				next
			if ($1 ~ /^[0-9]+:$/ && ($4 == "OBJECT" || $4 == "COMMON")) {
				idx = $1
				sub(/:$/, "", idx)
				# Skip optional bracketed st_other tokens after Vis to find Ndx.
				k = 7
				while (k <= NF && $k ~ /^\[/) {
					while (k <= NF && $k !~ /\]$/)
						k++
					k++
				}
				name = (k < NF) ? $(k + 1) : "<unnamed>"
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
		END {
			if (!saw_symtab) {
				print "MISSING_SYMTAB"
				exit 2
			}
		}
	' "$symraw" "$relraw")
	awk_rc=$?
	set -e

	if [ "$awk_rc" -eq 2 ]; then
		echo "ERROR: $ko: missing .symtab (stripped module cannot be audited)" >&2
		failed=1
	elif [ "$awk_rc" -ne 0 ]; then
		echo "ERROR: $ko: awk parser failed ($awk_rc)" >&2
		failed=1
	elif [ -n "$bad" ]; then
		echo "ERROR: $ko branches to OBJECT/COMMON symbol(s):" >&2
		printf '%s\n' "$bad" | sed 's/^/  - /' >&2
		failed=1
	fi
done

if [ "$checked" -eq 0 ] || [ "$failed" -ne 0 ]; then
	exit 1
fi

echo "audit-ko-relocs: $checked module(s) clean"
