#!/usr/bin/env sh
# SPDX-License-Identifier: GPL-2.0-only
#
# Audit built arm64 .ko modules for OBJECT/COMMON symbols targeted by direct
# branch relocations (R_AARCH64_CALL26 / R_AARCH64_JUMP26). Matches by exact
# ELF .symtab index (r_info >> 32) to catch data/function-pointer symbols
# misdeclared as functions across translation units without false positives
# from unrelated local symbols sharing a name.

set -eu
export LC_ALL=C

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

report=$(mktemp)
trap 'rm -f "$report"' EXIT
trap 'exit 1' HUP INT TERM
failed=0

for ko in "$@"; do
	if [ ! -f "$ko" ]; then
		echo "ERROR: $ko: file not found" >&2
		failed=1
		continue
	fi
	# One readelf invocation; do not let a successful awk mask its exit code.
	if ! "$READELF" -W -h -s -r "$ko" > "$report" 2>/dev/null; then
		echo "ERROR: $ko: $READELF failed" >&2
		failed=1
		continue
	fi

	# GNU and LLVM may print relocations before symbols. Join on index at END.
	if ! awk -v ko="$ko" '
		function error(msg) {
			print "ERROR: " ko ": " msg
			failed = 1
		}
		function sym_index(info,    i, n) {
			n = 0
			for (i = 1; i <= length(info) - 8; i++)
				n = n * 16 + index("0123456789abcdef", tolower(substr(info, i, 1))) - 1
			return n
		}
		$1 == "Class:"   { class = $2; next }
		$1 == "Machine:" { machine = $2; next }
		$1 == "Type:"    { type = $2; next }
		/^Symbol table / {
			symtab = ($3 == "'\''.symtab'\''")
			if (symtab)
				expected_syms = $(NF - 1)
			next
		}
		symtab && $1 ~ /^[0-9]+:$/ {
			if ($1 != (nsyms + 0) ":" || NF < 7)
				error("invalid .symtab row: " $0)
			idx = nsyms++
			if ($4 == "OBJECT" || $4 == "COMMON") {
				# Optional [<other>: ...] tokens can precede Ndx.
				k = 7
				while (k <= NF && $k ~ /^\[/) {
					while (k <= NF && $k !~ /\]$/)
						k++
					k++
				}
				name = (k < NF) ? $(k + 1) : "<unnamed>"
				obj[idx] = name " (" $5 " " $4 ")"
			}
			next
		}
		/^Relocation section / {
			expected_rels += $(NF - 1)
			next
		}
		$3 ~ /^R_AARCH64_/ {
			nrels++
			if ($3 != "R_AARCH64_CALL26" && $3 != "R_AARCH64_JUMP26")
				next
			if ($2 !~ /^[[:xdigit:]]+$/ || length($2) <= 8 || length($2) > 16)
				error("invalid branch r_info: " $2)
			else
				branches[sym_index($2)] = $3
		}
		END {
			if (class != "ELF64" || machine != "AArch64" || type != "REL")
				error("expected an ELF64 AArch64 relocatable object")
			if (!expected_syms || nsyms != expected_syms)
				error("missing or incomplete .symtab")
			if (!expected_rels || nrels != expected_rels)
				error("missing or incomplete relocation table")
			for (idx in branches) {
				nidx = idx + 0
				if (nidx == 0 || nidx >= nsyms)
					error("invalid branch symbol index " idx)
				else if (idx in obj)
					error("branch to " obj[idx] " via " branches[idx])
			}
			exit failed
		}
	' "$report" >&2; then
		failed=1
	fi
done

[ "$failed" -eq 0 ] || exit 1
echo "audit-ko-relocs: $# module(s) clean"
