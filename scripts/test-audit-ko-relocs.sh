#!/usr/bin/env sh
# SPDX-License-Identifier: GPL-2.0-only
# Parser fixtures complement the real readelf runs on every KMI in CI.
set -eu

audit=$(dirname "$0")/audit-ko-relocs.sh
tmp=$(mktemp -d)
trap 'rm -f "$tmp/readelf" "$tmp/report"; rmdir "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
export READELF="$tmp/readelf"
printf '%s\n' '#!/bin/sh' 'for file do :; done' 'cat "$file"' > "$READELF"
chmod +x "$READELF"

fixture() {
	# Same name at two indices, with optional st_other tokens before Ndx.
	cat <<EOF
  Class: ELF64
  Type: REL (Relocatable file)
  Machine: AArch64
Relocation section '.rela.text' at offset 0x80 contains 1 entry:
0000000000000008  $1 $2 0000000000000000 shared + 0
Symbol table '.symtab' contains 3 entries:
  0: 0000000000000000 0 NOTYPE LOCAL DEFAULT UND
  1: 0000000000000000 8 $3 LOCAL DEFAULT [<other>: 80] 3 shared
  2: 0000000000000000 0 FUNC GLOBAL DEFAULT UND shared
EOF
}

good() {
	fixture 000000020000011b R_AARCH64_CALL26 OBJECT
}

reject() {
	if message=$("$audit" "$tmp/report" 2>&1); then
		echo "unexpected pass: $1" >&2
		exit 1
	fi
	case "$message" in
		*"$1"*) ;;
		*) echo "expected '$1', got: $message" >&2; exit 1 ;;
	esac
}

good > "$tmp/report"
"$audit" "$tmp/report"
fixture 0000000100000101 R_AARCH64_ABS64 OBJECT > "$tmp/report"
"$audit" "$tmp/report"
fixture 000000010000011b R_AARCH64_CALL26 OBJECT > "$tmp/report"
reject 'shared (LOCAL OBJECT) via R_AARCH64_CALL26'
fixture 000000010000011a R_AARCH64_JUMP26 COMMON > "$tmp/report"
reject 'shared (LOCAL COMMON) via R_AARCH64_JUMP26'
fixture 000000030000011b R_AARCH64_CALL26 OBJECT > "$tmp/report"
reject 'invalid branch symbol index'
fixture 011b R_AARCH64_CALL26 OBJECT > "$tmp/report"
reject 'invalid branch r_info'
good | sed 's/Machine: .*/Machine: x86-64/' > "$tmp/report"
reject 'expected an ELF64 AArch64'
good | sed '/^Symbol table/,$d' > "$tmp/report"
reject 'incomplete .symtab'
good | sed '$d' > "$tmp/report"
reject 'incomplete .symtab'
good | sed '/R_AARCH64/d' > "$tmp/report"
reject 'incomplete relocation table'

# Numeric index comparison across decimal digit boundaries (e.g. "9" vs 10 in gawk).
{
	cat <<'EOF'
  Class: ELF64
  Type: REL (Relocatable file)
  Machine: AArch64
Relocation section '.rela.text' at offset 0x80 contains 1 entry:
0000000000000008  000000090000011b R_AARCH64_CALL26 0000000000000000 fn9 + 0
Symbol table '.symtab' contains 10 entries:
  0: 0000000000000000 0 NOTYPE LOCAL DEFAULT UND
  1: 0000000000000000 0 FUNC LOCAL DEFAULT 1 fn1
  2: 0000000000000000 0 FUNC LOCAL DEFAULT 1 fn2
  3: 0000000000000000 0 FUNC LOCAL DEFAULT 1 fn3
  4: 0000000000000000 0 FUNC LOCAL DEFAULT 1 fn4
  5: 0000000000000000 0 FUNC LOCAL DEFAULT 1 fn5
  6: 0000000000000000 0 FUNC LOCAL DEFAULT 1 fn6
  7: 0000000000000000 0 FUNC LOCAL DEFAULT 1 fn7
  8: 0000000000000000 0 FUNC LOCAL DEFAULT 1 fn8
  9: 0000000000000000 0 FUNC GLOBAL DEFAULT UND fn9
EOF
} > "$tmp/report"
"$audit" "$tmp/report"
echo 'audit-ko-relocs: parser tests passed'
