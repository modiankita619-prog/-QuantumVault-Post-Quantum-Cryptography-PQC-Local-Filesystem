#!/usr/bin/env bash
# Week 4 automated check: master-password key protection, locked memory,
# no core dumps, and the polished CLI (init / mount / unmount / verify /
# status / change-password).
cd "$(dirname "$0")/../quantumvault" || exit 1
source ~/.cargo/env 2>/dev/null || true
BIN=./target/release/quantumvault
[ -x "$BIN" ] || { echo "Build first: bash scripts/05_build_week2.sh"; exit 1; }

W=$(mktemp -d /tmp/qv-test4.XXXXXX)
V=$W/vault; MNT=$W/mnt; LOG=$W/vault.log
PW1="correct horse battery"; PW2="staple new passphrase"; BADPW="wrong password 123"
mkdir -p "$MNT"
FAILED=0
PID=""

ok()  { echo "  [PASS] $1"; }
bad() { echo "  [FAIL] $1"; FAILED=1; }

start_vault() {  # $1 = master password
  QV_PASSWORD="$1" "$BIN" mount "$V" "$MNT" >>"$LOG" 2>&1 &
  PID=$!
  for _ in $(seq 1 100); do
    mountpoint -q "$MNT" && return 0
    sleep 0.1
  done
  return 1
}

stop_vault() {
  "$BIN" unmount "$MNT" >/dev/null 2>&1 || fusermount3 -u "$MNT" 2>/dev/null
  wait "$PID" 2>/dev/null
}

finish() {
  rm -rf "$W"
  echo
  if [ "$FAILED" -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "SOME CHECKS FAILED"; fi
  exit "$FAILED"
}

flip_byte() {  # usage: flip_byte <file> <offset>
  local B NEW
  B=$(dd if="$1" bs=1 skip="$2" count=1 2>/dev/null | xxd -p)
  NEW=$(printf '%02x' $(( 0x$B ^ 0xFF )))
  printf "\\x$NEW" | dd of="$1" bs=1 seek="$2" conv=notrunc 2>/dev/null
}

echo "== 1. Initialise a vault with a master password"
if QV_PASSWORD="$PW1" "$BIN" init "$V" >/dev/null 2>&1; then ok "vault initialised"; else bad "init failed"; finish; fi
ALL=1
for f in pk.bin sig_pk.bin sk.qvk sig_sk.qvk; do [ -f "$V/keys/$f" ] || ALL=0; done
if [ "$ALL" -eq 1 ]; then ok "public keys and protected secret keys written"; else bad "key files missing"; fi
if [ ! -e "$V/keys/sk.bin" ] && [ ! -e "$V/keys/sig_sk.bin" ]; then ok "no unprotected secret key files on disk"; else bad "unprotected secret key found"; fi
if [ "$(head -c 4 "$V/keys/sk.qvk")" = "QVK1" ]; then ok "secret key file is in the protected QVK1 format"; else bad "secret key file is not protected"; fi
if [ "$(stat -c %a "$V/keys/sk.qvk")" = "600" ]; then ok "secret key file permissions are 600"; else bad "wrong permissions on sk.qvk"; fi
if QV_PASSWORD="$PW1" "$BIN" init "$V" >/dev/null 2>&1; then bad "init overwrote an existing vault"; else ok "init refuses to overwrite an existing vault"; fi
if QV_PASSWORD="short" "$BIN" init "$W/weak" >/dev/null 2>&1; then bad "weak password accepted"; else ok "too-short password rejected"; fi
if "$BIN" status "$V" 2>&1 | grep -q "protected by master password"; then ok "status reports the keys as password protected"; else bad "status output wrong"; fi

echo "== 2. A wrong password cannot unlock the vault"
OUT=$(QV_PASSWORD="$BADPW" "$BIN" mount "$V" "$MNT" 2>&1); RC=$?
if [ "$RC" -ne 0 ] && echo "$OUT" | grep -q "wrong password"; then ok "wrong password rejected"; else bad "wrong password was not rejected"; fi
if mountpoint -q "$MNT"; then bad "vault mounted with a wrong password"; else ok "nothing was mounted"; fi

echo "== 3. Mount with the right password and use the vault"
if start_vault "$PW1"; then ok "vault mounted"; else bad "mount failed"; cat "$LOG"; stop_vault; finish; fi
echo "TOP SECRET BLUEPRINT v1" > "$MNT/blueprint.txt"
if [ "$(cat "$MNT/blueprint.txt")" = "TOP SECRET BLUEPRINT v1" ]; then ok "file written and read back through the vault"; else bad "read-back failed"; fi

echo "== 4. Memory protection of the running vault process"
LCK=$(awk '/^VmLck:/ {print $2}' /proc/$PID/status)
if [ "${LCK:-0}" -gt 0 ]; then ok "keys are locked in RAM (VmLck = $LCK kB)"; else bad "no locked memory (check: ulimit -l)"; fi
if grep -Eq "Max core file size +0 +0" /proc/$PID/limits; then ok "core dumps are disabled"; else bad "core dumps are still enabled"; fi
if tr '\0' ' ' < /proc/$PID/cmdline | grep -q "$PW1"; then bad "password visible in the command line"; else ok "password is not on the command line"; fi
if grep -q "$PW1" "$LOG"; then bad "password found in the log"; else ok "password is not in the log"; fi

echo "== 5. Signatures verify offline without the password"
if "$BIN" verify "$V" </dev/null >/dev/null 2>&1; then ok "verify works without a password"; else bad "verify failed"; fi

echo "== 6. Unmount wipes the keys"
stop_vault
if mountpoint -q "$MNT"; then bad "still mounted"; else ok "vault unmounted"; fi
if grep -q "wiped from memory" "$LOG"; then ok "vault reported wiping the keys"; else bad "no wipe message in log"; fi

echo "== 7. Remount: data persists"
if start_vault "$PW1"; then
  if [ "$(cat "$MNT/blueprint.txt")" = "TOP SECRET BLUEPRINT v1" ]; then ok "file decrypts after remount"; else bad "file unreadable after remount"; fi
else
  bad "remount failed"
fi
stop_vault

echo "== 8. Tampering is still detected"
F="$V/data/blueprint.txt.qv"
cp "$F" "$W/orig"
flip_byte "$F" 1120
if "$BIN" verify "$V" </dev/null >/dev/null 2>&1; then bad "modified file not detected"; else ok "modified file detected by verify"; fi
cp "$W/orig" "$F"

echo "== 9. Change the master password"
if QV_PASSWORD="$PW1" QV_NEW_PASSWORD="$PW2" "$BIN" change-password "$V" >/dev/null 2>&1; then ok "password changed"; else bad "change-password failed"; fi
OUT=$(QV_PASSWORD="$PW1" "$BIN" mount "$V" "$MNT" 2>&1); RC=$?
if [ "$RC" -ne 0 ] && echo "$OUT" | grep -q "wrong password"; then ok "old password no longer works"; else bad "old password still accepted"; fi
if start_vault "$PW2"; then
  if [ "$(cat "$MNT/blueprint.txt")" = "TOP SECRET BLUEPRINT v1" ]; then ok "new password unlocks the same data"; else bad "data unreadable with new password"; fi
else
  bad "mount with new password failed"
fi
stop_vault

finish
