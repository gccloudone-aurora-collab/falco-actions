#!/usr/bin/env bash
# Match the CRD to the enforcer release managed by Renovate.
set -euo pipefail
version=$(yq -r '.inputs.enforcer-version.default' protect/action.yaml)
tag=${version%@*}
if [[ ! $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Expected a Tetragon release tag in protect/action.yaml" >&2
  exit 1
fi

base="https://raw.githubusercontent.com/cilium/tetragon/$tag/install/kubernetes/tetragon/crds-yaml"
curl --fail --silent --show-error --retry 3 "$base/cilium.io_tracingpolicies.yaml" |
  yq -e -o=json '.spec.versions[] | select(.name == "v1alpha1") | .schema.openAPIV3Schema' \
    >.git/cilium.io-tracingpolicy-v1alpha1.json
