#!/usr/bin/env bash
# Capture expected workflow commands before GitHub Actions can annotate them.
expect_error() {
  local expected=$1 output status=0
  shift
  output=$("$@" 2>&1) || status=$?
  if [[ $status != 1 || "$output" != "::error::$expected" ]]; then
    printf 'Expected %s to reject input with "%s", got status %s and output: %s\n' \
      "$1" "$expected" "$status" "$output" >&2
    return 1
  fi
}
