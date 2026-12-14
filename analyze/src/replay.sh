#!/usr/bin/env bash
# Replay one recording. The caller provides a separate directory for each artifact.
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../../common/resolve_image.sh"

# Resolve capture replay image
validate_capture_log_level "$CAPTURE_LOG_LEVEL"
if [[ "$RECORDING" == /tmp && -z "$REQUESTED_REF" && -f "$RECORDING/capture-metadata.json" ]]; then
  REQUESTED_REF=$(jq -r '.capture_image_ref // empty' "$RECORDING/capture-metadata.json")
fi
ref=$(resolve_capture_image "$REQUESTED_REF" "$CAPTURE_IMAGE" "$CAPTURE_VERSION")
export CAPTURE_IMAGE_REF="$ref"
if [[ -f "$RECORDING/capture-metadata.json" ]]; then
  recorded=$(jq -r '.capture_image_ref // empty' "$RECORDING/capture-metadata.json")
  if [[ "$recorded" != "$ref" ]]; then
    echo '::warning::Replay image differs from recorded capture image; verify compatibility or pass capture-image-ref from start'
  fi
fi

# Replay detection rules
if [ "$VERBOSE" = "true" ]; then
  set -x
  stat "$RECORDING"/capture.scap
fi

validate_detector_level "$DETECTOR_LOG_LEVEL"
validate_detector_level "$DETECTOR_PRIORITY"
if [[ "$FILTERS_CONFIG" == src/filters.config ]]; then
  FILTERS_CONFIG="$ACTION_PATH/$FILTERS_CONFIG"
fi
[[ -f "$FILTERS_CONFIG" && "$FILTERS_CONFIG" != *$'\n'* ]] || {
  echo '::error::Filters config not found or invalid'
  exit 1
}
mounts=()
if [[ -n "$CUSTOM_RULE_FILE" ]]; then
  [[ -f "$CUSTOM_RULE_FILE" ]] || {
    echo '::error::Custom detection rule file not found'
    exit 1
  }
  mounts+=(-v "$(realpath "$CUSTOM_RULE_FILE"):/etc/falco/rules.d/custom_rules.yaml:ro")
fi
if [[ "$DEFAULT_CI_CD_RULES" == true ]]; then
  mounts+=(-v "$ACTION_PATH/../rules/cicd_rules.yaml:/etc/falco/rules.d/cicd_rules.yaml:ro")
fi
FULL_IMAGE=$(resolve_image "$DETECTOR_IMAGE" "$DETECTOR_VERSION")
FULL_IMAGE=$(pin_image "$FULL_IMAGE")

docker run --rm --name detector \
  -v "$RECORDING:/tmp" \
  "${mounts[@]}" \
  --entrypoint falco "$FULL_IMAGE" \
  -o "log_level=$DETECTOR_LOG_LEVEL" -o "priority=$DETECTOR_PRIORITY" \
  -o "json_output=true" -o "file_output.enabled=true" -o "file_output.keep_alive=false" \
  -o "file_output.filename=/tmp/detection_events.json" -o "engine.kind=replay" \
  -o "engine.replay.capture_file=/tmp/capture.scap"

# Extract outbound connections
if [[ "$EXTRACT_CONNECTIONS" == true ]]; then
  # Strato exposes socket addresses through its typed IPv4 and IPv6 fields.
  OUTBOUND_FILTER='evt.type in {"connect", "sendto", "sendmsg", "sendmmsg"} and (fd.sip.v4 or fd.sip.v6) and not (fd.sip.v4 in {0.0.0.0, 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16})'
  CUSTOM_FILTERS=$(jq -r '.outbound_connections // [] | .[] | "and not (\(.condition) )"' "$FILTERS_CONFIG" | tr '\n' ' ' | sed 's/[[:space:]]*$//')
  if [ "$VERBOSE" = "true" ]; then
    echo "Custom filters: $CUSTOM_FILTERS"
  fi
  OUTBOUND_OUTPUT="%fd.sip.v4,%fd.sip.v6,%fd.sport,%proc.name,%proc.exepath,%user.name"
  outbound_evidence=$(mktemp "$RECORDING/outbound-evidence.XXXXXX")
  trap 'rm -f "$outbound_evidence"' EXIT
  "$GITHUB_ACTION_PATH/../common/extract_evidence.sh" filter "$RECORDING/capture.scap" "$OUTBOUND_FILTER $CUSTOM_FILTERS" "$OUTBOUND_OUTPUT" "$outbound_evidence"
  # Keep the fd.sip key consumed by the report and reputation checks.
  jq -c '{"fd.sip": (."fd.sip.v4" // ."fd.sip.v6")} + del(."fd.sip.v4", ."fd.sip.v6")' \
    "$outbound_evidence" >"$RECORDING/outbound.txt"
fi

# Extract written files
if [[ "$EXTRACT_WRITTEN_FILES" == true ]]; then
  FILE_WRITTEN_FILTER='evt.type in {"open", "openat", "openat2"} and evt.is_open_write == 1 and fd.typechar == "f" and fd.num >= 0'
  CUSTOM_FILTERS=$(jq -r '.written_files // [] | .[] | "and not (\(.condition) )"' "$FILTERS_CONFIG" | tr '\n' ' ' | sed 's/[[:space:]]*$//')
  if [ "$VERBOSE" = "true" ]; then
    echo "Custom filters: $CUSTOM_FILTERS"
  fi
  FILE_WRITTEN_OUTPUT="%fd.name,%proc.name,%proc.exepath,%proc.aexepath.1,%user.name"
  "$GITHUB_ACTION_PATH/../common/extract_evidence.sh" filter "$RECORDING/capture.scap" "$FILE_WRITTEN_FILTER $CUSTOM_FILTERS" "$FILE_WRITTEN_OUTPUT" "$RECORDING/files_written.txt"
fi

# Extract processes information
if [[ "$EXTRACT_PROCESSES" == true ]]; then
  PROC_FILTER='evt.type in {"execve", "execveat"} and evt.rawres == 0'
  CUSTOM_FILTERS=$(jq -r '.processes // [] | .[] | "and not (\(.condition) )"' "$FILTERS_CONFIG" | tr '\n' ' ' | sed 's/[[:space:]]*$//')
  if [ "$VERBOSE" = "true" ]; then
    echo "Custom filters: $CUSTOM_FILTERS"
  fi
  PROC_FILTER_OUTPUT="%proc.name,%proc.exepath,%proc.aname.1,%proc.aexepath.1,%user.name"
  "$GITHUB_ACTION_PATH/../common/extract_evidence.sh" filter "$RECORDING/capture.scap" "$PROC_FILTER $CUSTOM_FILTERS" "$PROC_FILTER_OUTPUT" "$RECORDING/proc.txt"
fi

# Extract DNS domains
if [[ "$EXTRACT_DNS" == true ]]; then
  DNS_FILTER='evt.type in {"recvmsg", "read", "recv", "recvfrom"} and fd.rport == 53 and fd.l4proto == "udp"'
  DNS_OUTPUT="%evt.buffer"
  "$GITHUB_ACTION_PATH/../common/extract_evidence.sh" filter "$RECORDING/capture.scap" "$DNS_FILTER" "$DNS_OUTPUT" "$RECORDING/buffers.txt"
  : >"$RECORDING/dns_extract_json.txt"
  if [[ ! -s "$RECORDING/buffers.txt" ]]; then
    echo "Warning: No contacted DNS domains found"
  else
    python3 "$GITHUB_ACTION_PATH/../common/dns_domains.py" <"$RECORDING/buffers.txt" >"$RECORDING/dns_extract_json.txt"
  fi
fi

# Extract docker container images
if [[ "$EXTRACT_CONTAINERS" == true ]]; then
  CONTAINER_FILTER='container.id and container.id != "host"'
  CONTAINER_OUTPUT="%container.id,%container.name,%container.image.repository,%container.image.tag"
  "$GITHUB_ACTION_PATH/../common/extract_evidence.sh" filter "$RECORDING/capture.scap" "$CONTAINER_FILTER" "$CONTAINER_OUTPUT" "$RECORDING/containers.txt"
  if [[ -s "$RECORDING/containers.txt" ]]; then
    sort -u -o "$RECORDING/containers.txt" "$RECORDING/containers.txt"
    echo "Sorted container evidence"
  else
    echo "No container evidence"
  fi
fi
