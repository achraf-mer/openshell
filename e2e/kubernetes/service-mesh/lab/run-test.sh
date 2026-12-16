#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
root=$(cd "$(dirname "$0")/../../../.." && pwd)
cd "$root"
export OPENSHELL_TEST_KUBECONFIG=${OPENSHELL_TEST_KUBECONFIG:-/tmp/openshell-istio-qualified-direct}
export XDG_CONFIG_HOME=${ISTIO_LAB_XDG_CONFIG_HOME:-/tmp/openshell-real-sidecar/xdg}
export OPENSHELL_GATEWAY=sidecar-lab
export OPENSHELL_GATEWAY_ENDPOINT=https://localhost:28091
export OPENSHELL_BIN=${OPENSHELL_BIN:-$root/target/debug/openshell}
export OPENSHELL_TEST_DISPOSABLE_GATEWAY=1
export OPENSHELL_TEST_KUBE_NAMESPACE=openshell-sidecar-lab
export OPENSHELL_TEST_KUBE_RELEASE=openshell
export OPENSHELL_TEST_PYTHON_IMAGE=python:3.12-alpine
export OPENSHELL_TEST_ISTIO_OUTPUT=${OPENSHELL_TEST_ISTIO_OUTPUT:-$root/results/istio/real-sidecar}
OPENSHELL_TEST_ISTIOD_IP=$(mise exec -- kubectl --kubeconfig="$OPENSHELL_TEST_KUBECONFIG" \
  get service istiod -n istio-system -o jsonpath='{.spec.clusterIP}')
export OPENSHELL_TEST_ISTIOD_IP
OPENSHELL_TEST_FORBIDDEN_IP=$(mise exec -- kubectl --kubeconfig="$OPENSHELL_TEST_KUBECONFIG" \
  get pod outside -n openshell-sidecar-lab -o jsonpath='{.status.podIP}')
export OPENSHELL_TEST_FORBIDDEN_IP
exec mise exec -- cargo test --manifest-path tests/suites/drivers/kubernetes/Cargo.toml \
  --target-dir "${CARGO_TARGET_DIR:-target}" -p istio-sidecar --features sidecar-lab \
  --test kubernetes-istio-single-sandbox -- --nocapture --test-threads=1
