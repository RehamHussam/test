#!/usr/bin/env bash
set -euo pipefail

# Installs the tools on a GitHub Linux runner. Python and Terraform are already there.
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
version=8.30.1
checksum=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
file="gitleaks_${version}_linux_x64.tar.gz"
bin="$RUNNER_TEMP/bin"

python -m pip install --quiet -r "$here/requirements.txt"
pipx install --quiet checkov==3.4.20

mkdir -p "$bin"
curl --fail --silent --show-error --location --max-time 60 --output "$RUNNER_TEMP/$file" \
  "https://github.com/gitleaks/gitleaks/releases/download/v${version}/${file}"
echo "$checksum  $RUNNER_TEMP/$file" | sha256sum --check
tar --extract --gzip --file "$RUNNER_TEMP/$file" --directory "$bin" gitleaks
echo "$bin" >> "$GITHUB_PATH"
