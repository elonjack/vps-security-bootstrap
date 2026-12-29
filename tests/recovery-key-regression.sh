#!/usr/bin/env bash
# Run as root in a disposable Debian container with openssh-client installed.
set -Eeuo pipefail

bootstrap=$(cd -- "$(dirname -- "$0")/.." && pwd)/bootstrap.sh
ssh_dir=/root/.ssh
authorized=$ssh_dir/authorized_keys
dropin=/etc/ssh/sshd_config.d/00-vps-security-bootstrap.conf
[[ $EUID -eq 0 && ! -e $ssh_dir && ! -L $ssh_dir && ! -e $dropin && ! -L $dropin ]] ||
  { echo 'The test requires a clean Debian container.' >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf -- "$work" "$ssh_dir"; rm -f -- "$dropin"' EXIT
install -d -m 0700 "$ssh_dir"
install -d "$(dirname -- "$dropin")"
printf '# Managed by vps-security-bootstrap\n' > "$dropin"
for key in daily recovery second; do
  ssh-keygen -q -t ed25519 -N '' -C "$key" -f "$work/$key"
done

# Preserve existing key options and handle a missing newline on the last line.
printf 'command="printf hello world",restrict %s' "$(cat "$work/daily.pub")" > "$work/original"
install -m 0600 "$work/original" "$authorized"
awk '{printf "%s\r\n", $0}' "$work/recovery.pub" > "$work/recovery-crlf.pub"
bash "$bootstrap" --add-recovery-key-file "$work/recovery-crlf.pub"
{ cat "$work/original"; printf '\n'; cat "$work/recovery.pub"; } > "$work/expected"
cmp "$work/expected" "$authorized"
test "$(stat -c '%u:%g:%a' "$authorized")" = 0:0:600
shopt -s nullglob
backups=("$ssh_dir"/authorized_keys.before-recovery.*)
test "${#backups[@]}" -eq 1
cmp "$work/original" "${backups[0]}"
test "$(stat -c '%u:%a' "${backups[0]}")" = 0:600

# Replaying a key or trying to re-add a restricted key must leave it alone.
for key in recovery daily; do
  bash "$bootstrap" --add-recovery-key-file "$work/$key.pub"
done
cmp "$work/expected" "$authorized"
backups=("$ssh_dir"/authorized_keys.before-recovery.*)
test "${#backups[@]}" -eq 1

cat "$work/recovery.pub" "$work/second.pub" > "$work/multiple.pub"
for bad_key in "$work/multiple.pub" "$work/second"; do
  if bash "$bootstrap" --add-recovery-key-file "$bad_key"; then
    echo 'Invalid recovery input was accepted.' >&2
    exit 1
  fi
done
if bash "$bootstrap" --add-recovery-key-file "$work/second.pub" --ssh-port 22; then
  echo 'The recovery operation accepted an unrelated option.' >&2
  exit 1
fi
cmp "$work/expected" "$authorized"

bash "$bootstrap" --add-recovery-key-file "$work/second.pub" &
first=$!
bash "$bootstrap" --add-recovery-key-file "$work/second.pub" &
second=$!
wait "$first" "$second"
test "$(ssh-keygen -l -f "$authorized" | wc -l)" -eq 3
backups=("$ssh_dir"/authorized_keys.before-recovery.*)
test "${#backups[@]}" -eq 2
test "$(cat "$dropin")" = '# Managed by vps-security-bootstrap'
