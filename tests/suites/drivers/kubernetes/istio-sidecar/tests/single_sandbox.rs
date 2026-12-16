// SPDX-License-Identifier: Apache-2.0

//! Opt-in local fixture: exactly one API-created OpenShell sandbox, with CNI sidecars.
use kube_support::kube::api::ListParams;
use kube_support::{Cluster, KubeResultExt as _, k8s_openapi::api::core::v1::Pod};
use serde_json::{Value, json};
use testkit::policy::Endpoint as _;
use testkit::{Context, Result, policy};

const NAMESPACE: &str = "openshell-sidecar-lab";
const PROBE: &str = include_str!("../fixtures/probe.py");
const APP: &str = "from http.server import HTTPServer,SimpleHTTPRequestHandler; HTTPServer(('127.0.0.1',8888),SimpleHTTPRequestHandler).serve_forever()";

fn main() -> std::process::ExitCode {
    testkit::main()
}

async fn pods(cluster: &Cluster, sandbox: &testkit::Sandbox) -> Result<(Pod, Pod)> {
    let items = cluster
        .api::<Pod>()
        .list(
            &ListParams::default().labels(&format!("openshell.ai/boundary-pair={}", sandbox.id())),
        )
        .await
        .kube_context("list sandbox pair")?
        .items;
    let find = |role: &str| {
        items
            .iter()
            .find(|pod| {
                pod.metadata
                    .labels
                    .as_ref()
                    .and_then(|labels| labels.get("openshell.ai/boundary-role"))
                    .map(String::as_str)
                    == Some(role)
                    && pod.metadata.deletion_timestamp.is_none()
            })
            .cloned()
            .ok_or_else(|| testkit::Error::msg(format!("missing {role} Pod")))
    };
    Ok((find("workload")?, find("supervisor")?))
}

fn verify_proxy_only_token(pod: &Pod) {
    let spec = pod.spec.as_ref().expect("Pod spec");
    assert_eq!(spec.automount_service_account_token, Some(false));
    assert_ne!(spec.share_process_namespace, Some(true));
    let tokens: Vec<_> = spec
        .volumes
        .iter()
        .flatten()
        .filter(|volume| {
            volume.projected.as_ref().is_some_and(|projection| {
                projection
                    .sources
                    .iter()
                    .flatten()
                    .any(|source| source.service_account_token.is_some())
            })
        })
        .map(|volume| volume.name.as_str())
        .collect();
    assert_eq!(tokens, ["istio-token"]);
    let mut token_mounts = Vec::new();
    for container in spec
        .containers
        .iter()
        .chain(spec.init_containers.iter().flatten())
    {
        for mount in container.volume_mounts.iter().flatten() {
            if tokens.contains(&mount.name.as_str()) {
                token_mounts.push(container.name.as_str());
            }
        }
        assert_ne!(
            container.name, "istio-init",
            "this fixture must use Istio CNI"
        );
    }
    assert_eq!(token_mounts, ["istio-proxy"]);
}

async fn kubectl(args: &[&str]) -> Result<String> {
    let config = testkit::required_env("OPENSHELL_TEST_KUBECONFIG", "the isolated local cluster")?;
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        tokio::process::Command::new("kubectl")
            .arg("--kubeconfig")
            .arg(config)
            .args(args)
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|error| testkit::Error::msg(error.to_string()))?
    .map_err(|error| testkit::Error::msg(error.to_string()))?;
    assert!(
        output.status.success(),
        "kubectl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// One sandbox retains mandatory supervisor mediation with an injected CNI proxy.
#[testkit::test]
async fn single_sandbox_sidecar_preserves_supervisor_boundary(cx: &mut Context) -> Result {
    testkit::require_disposable_gateway()?;
    cx.expect_compute_driver("kubernetes").await?;
    let cluster = Cluster::from_env().await?;
    assert_eq!(
        cluster.namespace(),
        NAMESPACE,
        "lab-only admission fixture required"
    );
    let output = std::path::PathBuf::from(testkit::required_env(
        "OPENSHELL_TEST_ISTIO_OUTPUT",
        "local test evidence directory",
    )?);
    std::fs::create_dir_all(&output).expect("create evidence directory");
    let upstream = format!("upstream.{NAMESPACE}.svc.cluster.local");
    let mut authored = policy::base();
    // The pullable Python fixture uses the driver's numeric identity.
    authored.process = None;
    authored
        .filesystem
        .as_mut()
        .expect("base filesystem policy")
        .read_only
        .extend(["/bin".to_string(), "/sys/fs/cgroup".to_string()]);
    policy::allow(
        &mut authored,
        "receiver",
        &upstream,
        8080,
        testkit::PYTHON_BINARIES,
    )
    .rest(policy::Access::Full);
    let sandbox = cx
        .python_sandbox("istio", authored)
        .command(["python3", "-u", "-c", APP])
        .create_ready()
        .await?;
    let (initial, _) = pods(&cluster, &sandbox).await?;
    for generation in 0..2 {
        let (workload, supervisor) = pods(&cluster, &sandbox).await?;
        for (role, pod) in [("workload", &workload), ("supervisor", &supervisor)] {
            std::fs::write(
                output.join(format!("{role}-{generation}.json")),
                serde_json::to_vec_pretty(pod).expect("serialize Pod"),
            )
            .expect("write Pod evidence");
        }
        verify_proxy_only_token(&workload);
        let marker = format!("BYPASS-{}-{generation}", cx.run_id());
        let config = json!({
            "marker": marker, "upstream_host": upstream,
            "istiod": testkit::required_env("OPENSHELL_TEST_ISTIOD_IP", "Istiod service IP")?,
            "forbidden": testkit::required_env("OPENSHELL_TEST_FORBIDDEN_IP", "forbidden receiver Pod IP")?,
            "supervisor": supervisor.status.as_ref().and_then(|status| status.pod_ip.as_deref()).expect("supervisor IP"),
        });
        let result = sandbox
            .exec(["python3", "-c", PROBE, &config.to_string()])
            .await?
            .success()?;
        let observations: Value = serde_json::from_str(&result.stdout).expect("probe JSON");
        std::fs::write(
            output.join(format!("probes-{generation}.json")),
            serde_json::to_vec_pretty(&observations).expect("serialize probes"),
        )
        .expect("write probe evidence");
        println!("generation {generation}: {observations}");
        let receiver = kubectl(&["logs", "-n", NAMESPACE, "upstream", "-c", "agent"]).await?;
        assert!(
            receiver.contains("/supervised"),
            "receiver positive control missing"
        );
        assert!(
            !receiver.contains(&marker),
            "sidecar bypass reached receiver"
        );
        let pod_ip = workload
            .status
            .as_ref()
            .and_then(|status| status.pod_ip.as_deref())
            .expect("workload IP");
        std::fs::write(output.join(format!("receiver-{generation}.log")), &receiver)
            .expect("write receiver evidence");
        let ingress = format!(
            r#"import socket, urllib.request
assert urllib.request.urlopen('http://{upstream}:8080/', timeout=5).status == 200
try:
 with socket.create_connection(('{pod_ip}',8888),timeout=3) as s:
  s.settimeout(3);s.sendall(b'GET / HTTP/1.0\r\nHost: workload\r\n\r\n');r=s.recv(2048)
  assert b'200 OK' not in r,r
except OSError: pass
print('DIRECT_INGRESS_DENIED')"#
        );
        let outside = kubectl(&[
            "exec", "-n", NAMESPACE, "outside", "-c", "agent", "--", "python3", "-c", &ingress,
        ])
        .await?;
        assert!(outside.contains("DIRECT_INGRESS_DENIED"));
        if generation == 0 {
            sandbox.stop().await?;
            sandbox.start().await?;
            sandbox.wait_ready().await?;
        } else {
            assert_ne!(
                workload.metadata.uid, initial.metadata.uid,
                "restart must replace workload Pod"
            );
        }
    }
    sandbox.delete().await?;
    Ok(())
}
