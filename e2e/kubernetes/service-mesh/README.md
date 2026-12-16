<!-- SPDX-License-Identifier: Apache-2.0 -->

# Istio sidecar experiment

This opt-in fixture exercises one real OpenShell sandbox with Istio CNI sidecars
on the workload and dedicated supervisor. It uses the standard gateway image's
experimental `trusted_sidecar` administrator configuration. No OpenShell build
patch or Istio patch is required. Without that configuration, OpenShell continues
to reject projected ServiceAccount tokens in workload Pods.

The admission contract is mesh-independent: it identifies one approved container,
its image and numeric identity, a private audience-bound token, and permitted
volumes. Mesh-specific injection metadata and bootstrap aliases are configuration.
Istio is the tested example; this does not establish compatibility with other meshes.

## Prerequisites

Use a disposable Kubernetes cluster with enforcing NetworkPolicy, Istio 1.32.1
CNI, an available Python 3.12 Alpine image, and the Agent Sandbox controller.
Use dedicated supervisors and a separate `openshell-sidecar-lab` namespace.
The gateway is outside the mesh in this fixture. The image build targets ARM64.

The namespace must not be enrolled in ambient mode. The fixture explicitly
injects sidecars into its workload, supervisor, receiver, and external client.

## Build images from this checkout

Run commands from the checkout root:

```shell
CONTAINER_ENGINE=docker IMAGE_REGISTRY=quay.io/ai-openshell \
IMAGE_TAG=istio-sidecar-lab PREBUILT_ARCH=arm64 \
  mise run build:docker:gateway
CONTAINER_ENGINE=docker IMAGE_REGISTRY=quay.io/ai-openshell \
IMAGE_TAG=istio-sidecar-lab PREBUILT_ARCH=arm64 \
  mise run build:docker:supervisor
CONTAINER_ENGINE=docker IMAGE_REGISTRY=quay.io/ai-openshell \
IMAGE_TAG=istio-sidecar-lab PREBUILT_ARCH=arm64 \
  mise run build:docker:sandbox
```

`lab/values.yaml` configures
an exact proxy image, distinct UID/GID, token audience/path/lifetime, allowed
mounts, and public metadata/CA volumes. Other sidecar volumes remain private.
Extra token projections, private mounts in other containers, shared process
namespaces, and ephemeral containers fail workload admission.

The example disables Istio proxy DNS capture and maps `istiod.istio-system.svc`
through a hostname alias. Update the alias if the Istiod Service IP changes, and
update the exact image contract when upgrading Istio. Keep the workload UID/GID
distinct from the proxy identity. Prefer an image digest in deployed contracts.

Push these images to a registry readable by the cluster, or import them into
k3d. Override the three Helm image references when using a private registry.
Keep credentials and client keys outside the checkout.

## Install the fixture

Set an explicit kubeconfig and read the current Istiod Service address:

```shell
SIDECAR_KUBECONFIG=/path/to/disposable-kubeconfig
ISTIOD_IP=$(kubectl --kubeconfig="$SIDECAR_KUBECONFIG" -n istio-system \
  get service istiod -o jsonpath='{.spec.clusterIP}')
kubectl --kubeconfig="$SIDECAR_KUBECONFIG" apply \
  -f e2e/kubernetes/service-mesh/lab/infra.yaml
helm --kubeconfig="$SIDECAR_KUBECONFIG" upgrade --install openshell \
  deploy/helm/openshell -n openshell-sidecar-lab \
  -f e2e/kubernetes/service-mesh/lab/values.yaml \
  --set-string 'gatewayConfig.openshell\.drivers\.kubernetes.trusted_sidecar.host_aliases.istiod\.istio-system\.svc='"$ISTIOD_IP" --wait
```

Layer private-registry image values after `lab/values.yaml` when needed. The
fixture allows workload Pod egress to Istiod TCP 15012, without general DNS
egress. That allowance applies to the whole Pod; the real test checks that a
mediated workload process cannot use it. Native OpenShell authentication and
its driver-owned network fences remain enabled.

Configure a private `sidecar-lab` CLI mTLS profile for `https://localhost:28091`,
using the release's `openshell-client-tls` bundle. See the Kubernetes setup docs
for Helm client certificate extraction. Forward the gateway in another terminal:

```shell
kubectl --kubeconfig="$SIDECAR_KUBECONFIG" -n openshell-sidecar-lab \
  port-forward service/openshell 28091:8080
```

Run the opt-in test:

```shell
OPENSHELL_TEST_KUBECONFIG="$SIDECAR_KUBECONFIG" \
ISTIO_LAB_XDG_CONFIG_HOME=/path/to/private-xdg-config \
OPENSHELL_TEST_ISTIO_OUTPUT="$PWD/results/istio/sidecar" \
  bash e2e/kubernetes/service-mesh/lab/run-test.sh
```

`OPENSHELL_BIN` can select an existing CLI binary. The default is
`target/debug/openshell`. The test requires the `sidecar-lab` Cargo feature and
is not enabled in the ordinary Kubernetes CI matrix.

The operator installs the mesh injector and CNI, supplies this administrator
contract, and maintains the bootstrap NetworkPolicy. The contract neither installs
a mesh nor grants automatic control-plane egress. Do not allow sandbox users to
modify the contract, injection policies, or NetworkPolicies.

## Checks

The test creates one sandbox and repeats its checks after stop/start replaces
the workload Pod. It checks supervisor-mediated HTTP, policy-denied direct
Istiod/external/peer/control-port connections, private proxy credentials,
localhost HTTP/CONNECT attempts, and direct application ingress. The external
client first reaches the receiver as a positive control. Receiver logs must
contain supervised traffic and no bypass marker. The sandbox is cleaned up on
success or failure; the fixture release and receiver/client Pods remain.

Run focused admission and control-Service checks with:

```shell
mise exec -- cargo test -p openshell-driver-kubernetes --lib
```

The fixture does not qualify shared supervisors, multiple nodes, IPv6,
certificate renewal, control-plane outages, supervisor loss, or exposed-service
ingress through the optional app listener.
