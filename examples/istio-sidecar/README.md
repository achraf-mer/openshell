<!-- SPDX-License-Identifier: Apache-2.0 -->

# Istio sidecar example

Follow the [service-mesh guide](../../docs/kubernetes/service-mesh.mdx) for
prerequisites, installation, verification, and limitations. Run commands from the
checkout root. This example requires the experimental `trusted_sidecar` option;
older gateway images reject the configuration. Use a gateway build that includes
the OpenShell changes for this option; Istio itself needs no modification.

| File | Purpose |
| --- | --- |
| `values.yaml` | Administrator-owned sidecar contract; inherits chart image registry and repositories |
| `deployment.yaml` | Example namespace, workload bootstrap egress to Istiod, and strict mesh mTLS |
| `verification.yaml` | Disposable HTTP receiver, Service, mTLS policy, and external test client |
| `run-test.sh` | Supplies environment details to the opt-in testkit suite; does not install dependencies |

To build the example images from this checkout for an ARM64 test cluster:

```shell
CONTAINER_ENGINE=docker IMAGE_REGISTRY=quay.io/ai-openshell \
IMAGE_TAG=istio-sidecar-example PREBUILT_ARCH=arm64 mise run build:docker:gateway
CONTAINER_ENGINE=docker IMAGE_REGISTRY=quay.io/ai-openshell \
IMAGE_TAG=istio-sidecar-example PREBUILT_ARCH=arm64 mise run build:docker:supervisor
CONTAINER_ENGINE=docker IMAGE_REGISTRY=quay.io/ai-openshell \
IMAGE_TAG=istio-sidecar-example PREBUILT_ARCH=arm64 mise run build:docker:sandbox
```

Import the resulting images into the test cluster, or push them to a registry
readable by its nodes and supply image overrides. Set the guide's
`OPENSHELL_IMAGE_TAG` to `istio-sidecar-example` for these builds. Choose the
architecture matching your cluster.

The test uses one real sandbox and repeats its checks after stop/start. It removes
its sandbox; the Helm release and the receiver/client Pods remain for inspection.
The suite is manual and is not provisioned or run by the standard CI matrix.
