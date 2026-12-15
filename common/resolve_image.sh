#!/usr/bin/env bash
# Source this file from Bash. All inputs are data, never shell code.
resolve_image() {
  local repository=${1:?image repository required} version=${2:?image version required}
  if [[ ! "$repository" =~ ^[a-z0-9][a-z0-9._:/-]*$ || "${repository##*/}" == *:* ]]; then
    echo "::error::Expected an image repository without a tag or digest: $repository" >&2
    return 1
  fi
  local tag='[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}'
  local digest='sha256:[a-f0-9]{64}'
  # The tag documents the release. Pull by digest so a moved tag cannot change it.
  if [[ "$version" =~ ^($tag@)?$digest$ ]]; then
    printf '%s@%s\n' "$repository" "${version##*@}"
  elif [[ "$version" =~ ^${tag}$ ]]; then
    printf '%s:%s\n' "$repository" "$version"
  else
    echo "::error::Invalid image tag or SHA256 digest" >&2
    return 1
  fi
}

# Return only the informational tag from an already validated version.
configured_image_tag() {
  local version=$1
  if [[ "$version" == sha256:* ]]; then
    return 0
  fi
  printf '%s\n' "${version%@*}"
}

pin_image() {
  local requested=$1 digest_ref
  docker pull "$requested" >&2 || return 1
  if [[ "$requested" == *@sha256:* ]]; then
    printf '%s\n' "$requested"
    return
  fi
  digest_ref=$(docker image inspect --format '{{index .RepoDigests 0}}' "$requested") || return 1
  if [[ ! "$digest_ref" =~ @sha256:[a-f0-9]{64}$ ]]; then
    echo "::error::Unable to resolve immutable image digest for $requested" >&2
    return 1
  fi
  printf '%s\n' "$digest_ref"
}

# Strato and dumpcalls use Wireshark diagnostic levels, sent to stderr.
validate_capture_log_level() {
  case "$1" in
    noisy | debug | info | message | warning | critical | error) ;;
    *)
      echo '::error::Invalid capture log level' >&2
      return 1
      ;;
  esac
}

resolve_capture_image() {
  local ref=$1 repository=$2 version=$3

  if [[ -n "$ref" ]]; then
    [[ "$ref" == *@sha256:* ]] || {
      echo '::error::Expected an immutable capture-image-ref' >&2
      return 1
    }

    ref=$(resolve_image "${ref%@*}" "${ref##*@}") || return 1
  else
    ref=$(resolve_image "$repository" "$version") || return 1
  fi

  pin_image "$ref"
}

validate_detector_level() {
  case "$1" in
    emergency | alert | critical | error | warning | notice | info | debug) ;;
    *)
      echo '::error::Invalid detector log level or priority' >&2
      return 1
      ;;
  esac
}
