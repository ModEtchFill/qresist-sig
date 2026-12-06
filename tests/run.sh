#!/usr/bin/env bash
# End-to-end + interoperability tests for qsignify.
#
#   python reference  (qsignify.py, OpenSSL backend)
#   native reference  (src/qsignify, liboqs)                [if built]
#   BouncyCastle      (java/QSignifyVerify.java)            [if BCPROV_JAR set]
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

printf 'the quick brown fox\n' > "$tmp/msg"
printf 'the quick brown fix\n' > "$tmp/bad"

native=""
[[ -x "$here/src/qsignify" ]] && native="$here/src/qsignify"

bcjar="${BCPROV_JAR:-}"
bc=""
if [[ -n "$bcjar" && -f "$bcjar" ]] && command -v javac >/dev/null; then
  mkdir -p "$tmp/classes"
  javac -cp "$bcjar" -d "$tmp/classes" "$here/java/QSignifyVerify.java"
  bc="$tmp/classes:$bcjar"
fi

pass=0
fail=0
check() { # description, command...
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then
    echo "  ok   $desc"; pass=$((pass + 1))
  else
    echo "  FAIL $desc"; fail=$((fail + 1))
  fi
}
check_fail() {
  local desc="$1"; shift
  if "$@" >/dev/null 2>&1; then
    echo "  FAIL $desc (unexpectedly accepted)"; fail=$((fail + 1))
  else
    echo "  ok   $desc"; pass=$((pass + 1))
  fi
}

run_native() {
  python3 - "$@" <<'PY'
import os
import pty
import select
import subprocess
import sys
import time

master, slave = pty.openpty()
proc = subprocess.Popen(
    sys.argv[1:], stdin=slave, stdout=slave, stderr=slave, close_fds=True
)
os.close(slave)
output = b""
sent = set()
password = os.environ.get(
    "QSIGNIFY_TEST_PASSPHRASE", "test passphrase only"
).encode()
prompts = (b"Enter passphrase: ", b"Confirm passphrase: ")
arguments = sys.argv[1:]
expected = {0, 1} if "-G" in arguments else ({0} if "-S" in arguments else set())
deadline = time.monotonic() + 90
try:
    while proc.poll() is None and time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.1)
        if ready:
            try:
                output += os.read(master, 4096)
            except OSError:
                break
            for index, prompt in enumerate(prompts):
                if index not in sent and prompt in output:
                    os.write(master, password + b"\n")
                    sent.add(index)
    if proc.poll() is None:
        proc.terminate()
        proc.wait()
        raise SystemExit("native qsignify timed out")
finally:
    os.close(master)
if sent != expected:
    raise SystemExit(f"unexpected passphrase prompts: expected {expected}, got {sent}")
if proc.returncode != 0:
    sys.stderr.buffer.write(output)
    raise SystemExit(proc.returncode)
PY
}

is_encrypted_native_key() {
  python3 - "$1" <<'PY'
import base64
import sys

with open(sys.argv[1], "rb") as keyfile:
    payload = base64.b64decode(keyfile.read().splitlines()[1])
raise SystemExit(0 if payload[10:14] == b"QSE1" else 1)
PY
}

tamper_native_key() {
  python3 - "$1" "$2" <<'PY'
import base64
import os
import sys

with open(sys.argv[1], "rb") as source:
    lines = source.read().splitlines()
payload = bytearray(base64.b64decode(lines[1]))
payload[42] ^= 1
lines[1] = base64.b64encode(payload)
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "wb") as target:
    target.write(b"\n".join(lines) + b"\n")
PY
}

wrong_passphrase_sign() {
  QSIGNIFY_TEST_PASSPHRASE=wrong run_native "$@"
}

for a in Q2 Q3 Q5; do
  echo "== $a =="

  # --- python reference ---
  python3 "$here/qsignify.py" -G -a "$a" -p "$tmp/$a.p.pub" -s "$tmp/$a.p.sec" -c "py $a" >/dev/null
  python3 "$here/qsignify.py" -S -s "$tmp/$a.p.sec" -m "$tmp/msg" -x "$tmp/$a.p.sig" >/dev/null
  check "python: verifies own signature" \
    python3 "$here/qsignify.py" -V -p "$tmp/$a.p.pub" -m "$tmp/msg" -x "$tmp/$a.p.sig" -q
  check_fail "python: rejects tampered message" \
    python3 "$here/qsignify.py" -V -p "$tmp/$a.p.pub" -m "$tmp/bad" -x "$tmp/$a.p.sig" -q
  python3 "$here/qsignify.py" -G -a "$a" -p "$tmp/$a.other.pub" -s "$tmp/$a.other.sec" -c other >/dev/null
  check_fail "python: rejects wrong key" \
    python3 "$here/qsignify.py" -V -p "$tmp/$a.other.pub" -m "$tmp/msg" -x "$tmp/$a.p.sig" -q

  # --- native liboqs reference ---
  if [[ -n "$native" ]]; then
    run_native "$native" -G -a "$a" -p "$tmp/$a.c.pub" -s "$tmp/$a.c.sec" -c "native $a" >/dev/null
    check "native: encrypts secret key" is_encrypted_native_key "$tmp/$a.c.sec"
    run_native "$native" -S -s "$tmp/$a.c.sec" -m "$tmp/msg" -x "$tmp/$a.c.sig" >/dev/null
    check_fail "native: rejects wrong passphrase" \
      wrong_passphrase_sign "$native" -S -s "$tmp/$a.c.sec" -m "$tmp/msg" -x "$tmp/$a.c.sig"
    tamper_native_key "$tmp/$a.c.sec" "$tmp/$a.c.tampered.sec"
    check_fail "native: rejects modified secret key" \
      run_native "$native" -S -s "$tmp/$a.c.tampered.sec" -m "$tmp/msg" -x "$tmp/$a.c.sig"
    check "native: verifies own signature" \
      "$native" -V -p "$tmp/$a.c.pub" -m "$tmp/msg" -x "$tmp/$a.c.sig" -q
    check_fail "native: rejects tampered message" \
      "$native" -V -p "$tmp/$a.c.pub" -m "$tmp/bad" -x "$tmp/$a.c.sig" -q
    check_fail "native: rejects wrong key" \
      "$native" -V -p "$tmp/$a.other.pub" -m "$tmp/msg" -x "$tmp/$a.c.sig" -q

    check "cross: python verifies native" \
      python3 "$here/qsignify.py" -V -p "$tmp/$a.c.pub" -m "$tmp/msg" -x "$tmp/$a.c.sig" -q
    check "cross: native verifies python" \
      "$native" -V -p "$tmp/$a.p.pub" -m "$tmp/msg" -x "$tmp/$a.p.sig" -q
  fi

  # --- BouncyCastle ---
  if [[ -n "$bc" ]]; then
    check "BC: verifies python" \
      java -cp "$bc" QSignifyVerify "$tmp/$a.p.pub" "$tmp/msg" "$tmp/$a.p.sig"
  fi
  if [[ -n "$bc" && -n "$native" ]]; then
    check "BC: verifies native" \
      java -cp "$bc" QSignifyVerify "$tmp/$a.c.pub" "$tmp/msg" "$tmp/$a.c.sig"
  fi
done

echo
echo "passed: $pass   failed: $fail"
[[ -n "$native" ]] || echo "(native tests skipped: build with 'make -C src')"
[[ -n "$bc" ]] || echo "(BouncyCastle tests skipped: set BCPROV_JAR=/path/to/bcprov-jdk18on-1.79.jar)"
[[ "$fail" -eq 0 ]]
