#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <file-with-one-host-per-line>" >&2
  exit 2
fi

hosts_file="$1"
failed=0

check_host() {
  local host="$1"
  curl --silent --fail --max-time 5 --output /dev/null "https://${host}"
}

while read -r host || [[ -n "$host" ]]; do
  [[ -z "$host" || "$host" == \#* ]] && continue
  if check_host "$host"; then
    echo "OK    $host"
  else
    echo "FAIL  $host"
    failed=$((failed + 1))
  fi
done < "$hosts_file"

echo "Failed hosts: $failed"
[[ "$failed" -eq 0 ]]
