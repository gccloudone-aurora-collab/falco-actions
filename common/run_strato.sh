#!/usr/bin/env bash
# Read a capture without host privileges or network access. Write JSON lines with
# the selected field names, preserving the report converters' input contract.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/resolve_image.sh"
: "${STRATO_IMAGE_REF:?Resolved Strato image reference required}"
STRATO_LOG_LEVEL=${STRATO_LOG_LEVEL:-warning}
validate_strato_log_level "$STRATO_LOG_LEVEL"
if [[ $# != 5 || $1 != filter ]]; then
  echo "Usage: $0 filter <scap_file> <display_filter> <%field,...> <output_file>" >&2
  exit 1
fi
scap_file=$2 filter=$3 fields=$4 output=$5
if [[ "$scap_file" != /tmp/* || "$output" != /tmp/* ]]; then
  echo 'Input and output files must be under /tmp' >&2
  exit 1
fi
args=()
IFS=, read -r -a requested_fields <<< "$fields"
for field in "${requested_fields[@]}"; do
  [[ "$field" =~ ^%[a-zA-Z0-9_.]+$ ]] || { echo 'Invalid output field' >&2; exit 1; }
  args+=(-e "${field#%}")
done
# Strato emits a JSON array with fields under _source.layers. Stage the result
# so neither an invalid filter nor a failed container leaves a successful report.
raw=$(mktemp /tmp/strato-output.XXXXXX)
trap 'rm -f "$raw"' EXIT
docker run --rm --network none --read-only \
  -v /tmp:/tmp:ro --entrypoint strato "$STRATO_IMAGE_REF" \
  --log-level "$STRATO_LOG_LEVEL" -n -r "$scap_file" -Y "$filter" \
  -T json "${args[@]}" > "$raw"
python3 "$(dirname "${BASH_SOURCE[0]}")/strato_json.py" "$fields" < "$raw" | sort -u > "$output"
