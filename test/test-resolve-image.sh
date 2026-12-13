#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "${BASH_SOURCE[0]}")/../common/resolve_image.sh"
source "$(dirname "${BASH_SOURCE[0]}")/expect-error.sh"

digest="sha256:$(printf '%064d' 0)"
[[ $(resolve_image ghcr.io/org/image latest) == ghcr.io/org/image:latest ]]
[[ $(resolve_image registry.example:5000/org/image "$digest") == "registry.example:5000/org/image@$digest" ]]
expect_error 'Invalid image tag or SHA256 digest' resolve_image ghcr.io/org/image sha256:bad
expect_error 'Expected an image repository without a tag or digest: ghcr.io/org/image:latest' resolve_image ghcr.io/org/image:latest latest
expect_error 'Expected an image repository without a tag or digest: bad;command' resolve_image 'bad;command' latest
validate_mode live
validate_mode analyze
expect_error 'mode must be live or analyze' validate_mode other
validate_capture_log_level warning
expect_error 'Invalid capture log level' validate_capture_log_level bogus
validate_detector_level debug
expect_error 'Invalid detector log level or priority' validate_detector_level trace
echo 'Image and log validation passed'
