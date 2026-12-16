#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
root=$(cd "$(dirname "$0")/../../../.." && pwd)
cd "$root"
patch=e2e/kubernetes/service-mesh/lab/driver.patch
git diff --quiet -- crates/openshell-driver-kubernetes/src/driver.rs crates/openshell-driver-kubernetes/src/lib.rs
git apply --check "$patch"
git apply "$patch"
restore() { git apply --reverse "$patch"; }
trap restore EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ "${1:-build}" == test ]]; then
  mise exec -- cargo test -p openshell-driver-kubernetes --lib istio_sidecar_lab::tests
  mise exec -- cargo test -p openshell-driver-kubernetes --lib sandbox_runtime::tests::service_selects_only_the_workload_boundary
else
  CONTAINER_ENGINE=docker IMAGE_TAG=istio-sidecar-lab PREBUILT_ARCH=arm64 \
    mise run build:docker:gateway
fi
