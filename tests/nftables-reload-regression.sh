#!/usr/bin/env bash
set -Eeuo pipefail

# Run inside the CI container, in its separate network namespace.
if [[ ! -f /.dockerenv ]]; then
  printf 'This test requires a disposable Docker container.\n' >&2
  exit 1
fi
existing_tables=$(nft list tables)
if [[ -n $existing_tables ]]; then
  printf 'This test requires a disposable Docker container with an empty nftables ruleset.\n' >&2
  exit 1
fi
work_dir=$(mktemp -d)
trap 'rm -rf -- "$work_dir"' EXIT

# Load the production functions before the entry point. Keep generated files in
# the temporary directory and keep service operations local to this fixture.
sed -e '/^# CI uses this path/,$d' \
  -e "s|/etc/vps-security|$work_dir/config|g" \
  -e "s|/etc/systemd/system/nftables.service.d|$work_dir/dropin|g" \
  -e "s|/usr/local/sbin/vps-security-load-firewall|$work_dir/loader|g" \
  bootstrap.sh > "$work_dir/functions.sh"
# shellcheck disable=SC1091
source "$work_dir/functions.sh"

systemctl() {
  local IFS=' '
  case "$*" in
    cat\ nftables.service|daemon-reload|enable\ nftables|is-active\ --quiet\ nftables) return 0 ;;
    *) printf 'Unexpected service command: %s\n' "$*" >&2; return 1 ;;
  esac
}

nft -f - <<'NFT'
table inet unrelated_test {
  chain bans {
    ip saddr 198.51.100.7 drop
  }
}
NFT
unrelated_before=$(nft -a list table inet unrelated_test)

apply_firewall_policy 52022 443 443
managed_before=$(nft -n list table inet "$FIREWALL_TABLE")
grep -F 'elements = { 443, 52022 }' <<< "$managed_before"
grep -F 'elements = { 443 }' <<< "$managed_before"

# Upgrade a legacy boot-only drop-in through the same path as menu option 7.
printf '[Service]\nExecStartPost=%s\n' "$FIREWALL_LOADER" > "$NFTABLES_DROPIN"
detect_current_ssh_port() { printf '52022\n'; }
reload_managed_firewall
diff -u <(printf '[Service]\nExecStartPost=%s\nExecReload=\nExecReload=%s\n' \
  "$FIREWALL_LOADER" "$FIREWALL_LOADER") "$NFTABLES_DROPIN"
reload_command=$(sed -n 's/^ExecReload=\(\/.*\)$/\1/p' "$NFTABLES_DROPIN")

# The effective reload command must reapply the table even if it is missing.
nft delete table inet "$FIREWALL_TABLE"
"$reload_command"
[[ $(nft -n list table inet "$FIREWALL_TABLE") == "$managed_before" ]]
"$reload_command"
[[ $(nft -n list table inet "$FIREWALL_TABLE") == "$managed_before" ]]

# A valid reload replaces the old port set rather than merging stale entries.
render_firewall_config "$FIREWALL_CONFIG" 52022 8443 443
"$reload_command"
managed_updated=$(nft -n list table inet "$FIREWALL_TABLE")
grep -F 'elements = { 8443, 52022 }' <<< "$managed_updated"
grep -F 'elements = { 443 }' <<< "$managed_updated"

# A validly parsed command that cannot apply must leave both tables intact.
managed_live=$(nft -a list table inet "$FIREWALL_TABLE")
printf '\nadd rule inet %s missing_chain drop\n' "$FIREWALL_TABLE" >> "$FIREWALL_CONFIG"
if "$reload_command"; then
  printf 'Invalid nftables reload unexpectedly succeeded.\n' >&2
  exit 1
fi
[[ $(nft -a list table inet "$FIREWALL_TABLE") == "$managed_live" ]]
[[ $(nft -a list table inet unrelated_test) == "$unrelated_before" ]]
