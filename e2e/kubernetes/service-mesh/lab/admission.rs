// SPDX-License-Identifier: Apache-2.0

//! Lab-only bridge for one real sidecar sandbox test; not a product option.
use k8s_openapi::api::core::v1::Pod;
use serde_json::{Value, json};

const NAMESPACE: &str = "openshell-sidecar-lab";
const IMAGE: &str = "docker.io/istio/proxyv2:1.32.1-distroless";

fn istiod_ip() -> Option<String> {
    if std::env::var("OPENSHELL_POD_NAMESPACE").ok().as_deref() != Some(NAMESPACE) {
        return None;
    }
    let value = std::env::var("OPENSHELL_ISTIO_SIDECAR_LAB_ISTIOD_IP").ok()?;
    value.parse::<std::net::Ipv4Addr>().ok()?;
    Some(value)
}

pub(crate) fn mutate_template(pod: &mut Value) {
    let Some(ip) = istiod_ip() else { return };
    let metadata = pod["metadata"].as_object_mut().expect("Pod metadata");
    let labels = metadata.entry("labels").or_insert_with(|| json!({}));
    labels["sidecar.istio.io/inject"] = json!("true");
    let annotations = metadata.entry("annotations").or_insert_with(|| json!({}));
    annotations["sidecar.istio.io/inject"] = json!("true");
    annotations["proxy.istio.io/config"] =
        json!(r#"{"proxyMetadata":{"ISTIO_META_DNS_CAPTURE":"false"}}"#);
    pod["spec"]["hostAliases"] = json!([{
        "ip": ip, "hostnames": ["istiod.istio-system.svc"]
    }]);
}

pub(crate) fn mutate_supervisor(pod: &mut Pod) {
    if pod.metadata.namespace.as_deref() != Some(NAMESPACE) || istiod_ip().is_none() {
        return;
    }
    let mut value = serde_json::to_value(&*pod).expect("serialize supervisor Pod");
    mutate_template(&mut value);
    *pod = serde_json::from_value(value).expect("deserialize supervisor Pod");
}

pub(crate) fn permits_proxy_token(pod: &Pod) -> bool {
    if pod.metadata.namespace.as_deref() != Some(NAMESPACE) || istiod_ip().is_none() {
        return false;
    }
    let Ok(value) = serde_json::to_value(pod) else {
        return false;
    };
    proxy_token_is_isolated(&value)
}

fn proxy_token_is_isolated(pod: &Value) -> bool {
    let spec = &pod["spec"];
    if spec["automountServiceAccountToken"] != false
        || spec["shareProcessNamespace"].as_bool() == Some(true)
        || spec["ephemeralContainers"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
    {
        return false;
    }
    let Some(volumes) = spec["volumes"].as_array() else {
        return false;
    };
    let tokens: Vec<_> = volumes
        .iter()
        .filter(|volume| {
            volume["projected"]["sources"]
                .as_array()
                .is_some_and(|sources| {
                    sources
                        .iter()
                        .any(|source| source.get("serviceAccountToken").is_some())
                })
        })
        .collect();
    if tokens.len() != 1 || tokens[0]["name"] != "istio-token" {
        return false;
    }
    let sources = tokens[0]["projected"]["sources"]
        .as_array()
        .expect("token sources");
    if sources.len() != 1
        || sources[0]["serviceAccountToken"]["audience"] != "istio-ca"
        || sources[0]["serviceAccountToken"]["path"] != "istio-token"
        || sources[0]["serviceAccountToken"]["expirationSeconds"]
            .as_u64()
            .is_none_or(|ttl| ttl == 0 || ttl > 43_200)
    {
        return false;
    }
    let containers: Vec<_> = ["containers", "initContainers"]
        .into_iter()
        .flat_map(|field| spec[field].as_array().into_iter().flatten())
        .collect();
    let proxies: Vec<_> = containers
        .iter()
        .copied()
        .filter(|container| container["name"] == "istio-proxy")
        .collect();
    if proxies.len() != 1 {
        return false;
    }
    let proxy = proxies[0];
    let security = &proxy["securityContext"];
    if proxy["image"] != IMAGE
        || proxy["args"][0] != "proxy"
        || proxy["args"][1] != "sidecar"
        || security["runAsUser"] != 1337
        || security["runAsGroup"] != 1337
        || security["runAsNonRoot"] != true
        || security["allowPrivilegeEscalation"] != false
        || security["capabilities"]["drop"] != json!(["ALL"])
        || security["capabilities"]["add"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
    {
        return false;
    }
    let Some(proxy_mounts) = proxy["volumeMounts"].as_array() else {
        return false;
    };
    if !proxy_mounts.iter().any(|mount| {
        mount["name"] == "istio-token" && mount["mountPath"] == "/var/run/secrets/tokens"
    }) {
        return false;
    }
    let private = [
        "istio-token",
        "workload-socket",
        "credential-socket",
        "workload-certs",
        "istio-envoy",
        "istio-data",
    ];
    let proxy_volumes = [
        "workload-socket",
        "credential-socket",
        "workload-certs",
        "istio-envoy",
        "istio-data",
        "istio-podinfo",
        "istio-token",
        "istiod-ca-cert",
        "istio-ca-crl",
    ];
    proxy_mounts.iter().all(|mount| {
        mount["name"]
            .as_str()
            .is_some_and(|name| proxy_volumes.contains(&name))
    }) && containers
        .iter()
        .filter(|container| container["name"] != "istio-proxy")
        .all(|container| {
            container["volumeMounts"]
                .as_array()
                .into_iter()
                .flatten()
                .all(|mount| {
                    mount["name"]
                        .as_str()
                        .is_some_and(|name| !private.contains(&name))
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_token_does_not_allow_workload_or_ephemeral_access() {
        let mut pod = json!({"spec": {
            "automountServiceAccountToken": false,
            "volumes": [{"name":"istio-token","projected":{"sources":[{"serviceAccountToken":{
                "audience":"istio-ca","path":"istio-token","expirationSeconds":43200
            }}]}}],
            "containers": [{"name":"agent"},{"name":"istio-proxy","image":IMAGE,"args":["proxy","sidecar"],
                "securityContext":{"runAsUser":1337,"runAsGroup":1337,"runAsNonRoot":true,
                    "allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}},
                "volumeMounts":[{"name":"istio-token","mountPath":"/var/run/secrets/tokens"}]}]
        }});
        assert!(proxy_token_is_isolated(&pod));
        pod["spec"]["containers"][0]["volumeMounts"] =
            json!([{"name":"istio-token","mountPath":"/stolen"}]);
        assert!(!proxy_token_is_isolated(&pod));
        pod["spec"]["containers"][0]["volumeMounts"] = json!([]);
        pod["spec"]["ephemeralContainers"] = json!([{"name":"extra"}]);
        assert!(!proxy_token_is_isolated(&pod));
        pod["spec"]["ephemeralContainers"] = json!([]);
        pod["spec"]["volumes"][0]["projected"]["sources"][0]["serviceAccountToken"]["audience"] =
            json!("kubernetes");
        assert!(!proxy_token_is_isolated(&pod));
    }
}
