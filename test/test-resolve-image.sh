#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../common/resolve_image.sh"
source "$(dirname "${BASH_SOURCE[0]}")/expect-error.sh"

digest="sha256:$(printf '%064d' 0)"
[[ $(resolve_image ghcr.io/org/image latest) == ghcr.io/org/image:latest ]]
[[ $(configured_image_tag "v1.8.0@$digest") == v1.8.0 ]]
[[ $(configured_image_tag v1.8.0) == v1.8.0 ]]
[[ -z $(configured_image_tag "$digest") ]]
[[ $(resolve_image registry.example:5000/org/image "$digest") == "registry.example:5000/org/image@$digest" ]]
expect_error 'Invalid image tag or SHA256 digest' resolve_image ghcr.io/org/image sha256:bad
expect_error 'Expected an image repository without a tag or digest: ghcr.io/org/image:latest' resolve_image ghcr.io/org/image:latest latest
expect_error 'Expected an image repository without a tag or digest: bad;command' resolve_image 'bad;command' latest
for invalid in "v1@sha256:bad" "v1:$digest" "@$digest" "v1@v2@$digest" "bad/tag@$digest"; do
  expect_error 'Invalid image tag or SHA256 digest' resolve_image ghcr.io/org/image "$invalid"
done
# Simulate a registry without Docker. Digest inputs must bypass tag inspection.
(
  docker() {
    case "$1" in
      pull) [[ "$2" == "$expected_pull" ]] ;;
      image)
        [[ "$expected_pull" != *@* ]] || return 1
        printf '%s\n' "$repository@$digest"
        ;;
      *) return 1 ;;
    esac
  }
  for repository in falcosecurity/falco ghcr.io/gccloudone-aurora-collab/strato-core quay.io/cilium/tetragon; do
    expected_pull="$repository:v2.3.4"
    [[ $(pin_image "$(resolve_image "$repository" v2.3.4)") == "$repository@$digest" ]]
    expected_pull="$repository@$digest"
    [[ $(pin_image "$(resolve_image "$repository" "$digest")") == "$expected_pull" ]]
    [[ $(pin_image "$(resolve_image "$repository" "v2.3.4@$digest")") == "$expected_pull" ]]
    [[ $(resolve_capture_image "" "$repository" "v2.3.4@$digest") == "$expected_pull" ]]
  done
  expected_pull="registry.example/capture@$digest"
  [[ $(resolve_capture_image "$expected_pull" ignored/repo ignored-tag) == "$expected_pull" ]]
)

validate_capture_log_level warning
expect_error 'Invalid capture log level' validate_capture_log_level bogus
validate_detector_level debug
expect_error 'Invalid detector log level or priority' validate_detector_level trace
echo 'Image and log validation passed'
