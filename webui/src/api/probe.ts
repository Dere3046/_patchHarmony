// SPDX-License-Identifier: GPL-2.0-only
// Only public capability bits. No module service, mount, unshare, or file writes.
export const CAPABILITY_PROBE = [
  'probe() { grep -qE "$2" "$3" 2>/dev/null; case $? in 0) echo "$1=1";; 1) echo "$1=0";; esac; }',
  'for fs in mqueue devtmpfs; do',
  '  probe "${fs}_fs" "(^|[[:space:]])$fs$" /proc/filesystems',
  '  probe "${fs}_mounted" "^[^ ]+ [^ ]+ $fs " /proc/self/mounts',
  'done',
  // Synthetic entries may support lookup by name without appearing in readdir.
  'for ns in pid pid_for_children ipc user; do',
  '  [ -L "/proc/self/ns/$ns" ] && echo "proc_$ns=1" || echo "proc_$ns=0"',
  'done',
  'for file in uid_map gid_map setgroups; do',
  '  [ -f "/proc/self/$file" ] && echo "proc_$file=1" || echo "proc_$file=0"',
  'done'
].join('\n');
