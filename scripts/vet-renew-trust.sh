#!/usr/bin/env bash
# Renews every trusted publisher in supply-chain/audits.toml for another year.
#
# cargo vet trusts a crate's releases by a publisher only up to the entry's end date, at most a
# year ahead. Once it passes, new releases need an audit or an exemption again, so Dependabot's
# updates stop passing the vet job. Run this before the earliest end date (CI warns 60 days
# ahead) and commit what it changes. Needs GNU date and sed, and cargo-vet 0.10.1, as in
# .github/workflows/ci.yml.
set -euo pipefail
cd "$(dirname "$0")/.."

end=$(date -u -d '+1 year -1 day' +%F)
# Only the [[trusted.*]] entries: an audit's own end date is not ours to move.
sed -i -E '/^\[\[trusted\./,/^$/ s/^end = "[0-9-]+"$/end = "'"$end"'"/' supply-chain/audits.toml
cargo vet
echo "Trusted publishers now end on $end."
