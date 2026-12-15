#!/usr/bin/env bash
# Read a capture without host privileges or network access. Write JSON lines with
# the selected field names, preserving the report converters' input contract.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/resolve_image.sh"
: "${CAPTURE_IMAGE_REF:?Resolved capture image reference required}"
CAPTURE_LOG_LEVEL=${CAPTURE_LOG_LEVEL:-warning}
validate_capture_log_level "$CAPTURE_LOG_LEVEL"
if [[ $# != 5 || $1 != filter ]]; then
  echo "Usage: $0 filter <scap_file> <display_filter> <%field,...> <output_file>" >&2
  exit 1
fi
scap_file=$2 filter=$3 fields=$4 output=$5
args=()
IFS=, read -r -a requested_fields <<<"$fields"
for field in "${requested_fields[@]}"; do
  [[ "$field" =~ ^%[a-zA-Z0-9_.]+$ ]] || {
    echo 'Invalid output field' >&2
    exit 1
  }
  args+=(-e "${field#%}")
done
# Strato emits a JSON array with fields under _source.layers. Stage the result
# so neither an invalid filter nor a failed container leaves a successful report.
raw=$(mktemp "${output%/*}/evidence-output.XXXXXX")
trap 'rm -f "$raw"' EXIT
docker run --rm \
  --user "$(id -u):$(id -g)" \
  --network none --log-driver none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -v "$scap_file:/tmp/capture.scap:ro" \
  --entrypoint strato "$CAPTURE_IMAGE_REF" \
  --log-level "$CAPTURE_LOG_LEVEL" \
  -n \
  -r /tmp/capture.scap \
  -Y "$filter" \
  -T json "${args[@]}" >"$raw"
python3 "$(dirname "${BASH_SOURCE[0]}")/normalize_evidence.py" "$fields" <"$raw" | sort -u >"$output"
