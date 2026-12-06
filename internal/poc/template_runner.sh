#!/bin/sh
set -u
printf 'KISHIRIKA_GUEST_KERNEL=%s\n' "$(uname -r)"
printf 'KISHIRIKA_GUEST_UID=%s\n' "$(id -u)"
printf 'KISHIRIKA_GUEST_CMDLINE=%s\n' "$(cat /proc/cmdline)"
@KISHIRIKA_SYSCTL_WRITE@
@KISHIRIKA_SYSCTL_READ@
printf 'KISHIRIKA_START\n'
printf 'KISHIRIKA_BUILD_START\n'
@KISHIRIKA_BUILD@
kishirika_build_rc=$?
printf 'KISHIRIKA_BUILD_END=%s\n' "$kishirika_build_rc"
printf 'KISHIRIKA_POC_START\n'
chmod -R a+rX . 2>/dev/null || true
chmod a+rwx . 2>/dev/null || true
chown -R nobody:nobody . 2>/dev/null || true
kishirika_priv=""
if command -v setpriv >/dev/null 2>&1; then
  kishirika_priv="setpriv --reuid=65534 --regid=65534 --clear-groups"
elif command -v runuser >/dev/null 2>&1; then
  kishirika_priv="runuser -u nobody --"
fi
if [ -z "$kishirika_priv" ]; then
  printf 'KISHIRIKA_NO_PRIVDROP\n'
  printf 'KISHIRIKA_POC_END=126\n'
@KISHIRIKA_PRIVDROP_FAIL@
  exit 126
fi
printf 'KISHIRIKA_RUN_UID=%s\n' "$($kishirika_priv id -u 2>/dev/null)"
kishirika_files="/etc/passwd /etc/shadow /usr/bin/su /bin/su /usr/bin/sudo /usr/bin/passwd /etc/sudoers /proc/sys/kernel/modprobe /proc/sys/kernel/core_pattern"
kishirika_sum() { [ -f "$1" ] && sha256sum "$1" 2>/dev/null | cut -d' ' -f1; }
kishirika_base=/tmp/.kishirika-hashes
: > "$kishirika_base"
for f in $kishirika_files; do printf '%s %s\n' "$f" "$(kishirika_sum "$f")" >> "$kishirika_base"; done
kishirika_cmd=""
@KISHIRIKA_POC_COMMAND@
if [ -z "$kishirika_cmd" ]; then
  poc_bin=""
  for candidate in .kishirika-poc poc exploit exp x a.out cve-2021-4034 dirtypipe pwnkit packet_edit_meme sley DirtyDecrypt; do
    if [ -f "$candidate" ] && [ -x "$candidate" ]; then poc_bin="$candidate"; break; fi
  done
  if [ -z "$poc_bin" ]; then
    poc_bin=$(find . -maxdepth 2 -type f -perm -u+x ! -name '*.sh' ! -name 'Makefile' ! -name '*.so' ! -name 'test_cve' ! -name 'fuse' ! -name 'gc' | head -n 1)
  fi
  if [ -z "$poc_bin" ]; then
    printf 'KISHIRIKA_NO_BINARY\n'
    printf 'KISHIRIKA_POC_END=127\n'
@KISHIRIKA_NO_BINARY_RESULT@
    exit 127
  fi
  kishirika_cmd="./$poc_bin"
  printf 'KISHIRIKA_POC_NAME=%s\n' "$poc_bin"
fi
@KISHIRIKA_POC_NAME@
printf 'id\nexit\n' | env HOME=/tmp USER=nobody LOGNAME=nobody $kishirika_priv $kishirika_cmd@KISHIRIKA_POC_ARGS@
kishirika_poc_rc=$?
printf 'KISHIRIKA_POC_END=%s\n' "$kishirika_poc_rc"
for f in $kishirika_files; do
  old=$(grep -F "$f " "$kishirika_base" | head -n1 | cut -d' ' -f2-)
  new=$(kishirika_sum "$f")
  if [ "$old" != "$new" ]; then printf 'KISHIRIKA_FS_CHANGED=%s\n' "$f"; fi
done
kishirika_root=0
for marker in /var/tmp/.suid_bash /var/tmp/cifswitch_rootsh; do
  if [ -u "$marker" ] && [ "$(stat -c %u "$marker" 2>/dev/null)" = 0 ]; then kishirika_root=1; fi
done
if grep -q '^root::' /etc/passwd 2>/dev/null; then kishirika_root=1; fi
if grep -q '^root::' /etc/shadow 2>/dev/null; then kishirika_root=1; fi
if ls /tmp/.lpe_* >/dev/null 2>&1; then kishirika_root=1; fi
printf 'KISHIRIKA_POST_ROOT=%s\n' "$kishirika_root"
printf 'KISHIRIKA_DMESG_START\n'
dmesg 2>/dev/null | tail -n 80
printf 'KISHIRIKA_DMESG_END\n'
@KISHIRIKA_RESULT@
exit "$kishirika_poc_rc"
