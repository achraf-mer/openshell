// SPDX-License-Identifier: Apache-2.0

//! Privileged (true guest root) VM runtime with boot-once BPF LSM sealing.

#![allow(unsafe_code)]

pub mod bpf_lsm;
pub mod path_view;
pub mod placement;

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use openshell_core::policy::SandboxPolicy;
use openshell_sandbox_backend::privileged::{
    PrivilegedGuestProfile, PrivilegedSandboxAuditEvidence,
};

use crate::linux::workload_launcher::WorkloadLauncher;
use crate::network_broker::NetworkBroker;
use bpf_lsm::{BpfLsmHandle, SealConfig, kernel_dev};
use placement::PrivilegedPlacement;

/// Runtime-private root tmpfs directory (holds bootstrap, CA material, state).
pub const RUNTIME_BASE_DIR: &str = "/run/openshell";
/// Runtime-owned CA material, bind-mounted read-only into the workload.
pub const RUNTIME_TLS_DIR: &str = "/run/openshell/tls";
/// Where the workload sees the CA material.
pub const WORKLOAD_TLS_DIR: &str = "/etc/openshell-tls";
/// Runtime-owned managed provider config root, bind-mounted read-only onto
/// `/run/openshell` inside the workload (containing `providers -> .generations/g<N>`).
pub const RUNTIME_PROVIDERS_DIR: &str = "/run/openshell/providers-root";
/// Where the workload mounts the read-only managed provider root.
pub const WORKLOAD_PROVIDERS_ROOT: &str = "/run/openshell";
/// Where the workload sees managed provider config files (symlink on `WORKLOAD_PROVIDERS_ROOT`).
pub const WORKLOAD_PROVIDERS_DIR: &str = "/run/openshell/providers";
/// Runtime-owned freezer cgroup parent (outside the workload's cgroupns).
pub const WORKLOAD_CGROUP_DIR: &str = "/sys/fs/cgroup/openshell-workload";
/// Workload's child cgroup directory (the workload's cgroupns root).
pub const WORKLOAD_CGROUP_INIT_DIR: &str = "/sys/fs/cgroup/openshell-workload/init";
/// Leaf cgroup inside `init/` where workload processes are placed so workloads
/// (e.g. systemd) can enable `cgroup.subtree_control` on `init/` without EBUSY.
pub const WORKLOAD_CGROUP_APP_DIR: &str = "/sys/fs/cgroup/openshell-workload/init/workload";

/// Hidden subcommand for the workload namespace holder (workload PID 1).
pub const WORKLOAD_HOLD_ROLE: &str = "workload-hold";
/// Hidden subcommand for the cgroup freezer qualification canary.
pub const FREEZE_CANARY_ROLE: &str = "guest-freeze-canary";
/// Hidden subcommand for the post-seal BPF LSM active self-probe.
pub const SEAL_PROBE_ROLE: &str = "guest-seal-probe";
/// Hidden subcommand for placed SFTP helper (runs inside workload namespaces).
pub const SFTP_ROLE: &str = "sftp-server";

/// Active self-probe run in a fresh non-shim child after `load_and_seal`:
/// verifies that BPF LSM denies `bpf()` and `AF_VSOCK` for non-shim tasks.
pub fn run_seal_probe() -> io::Result<()> {
    // SAFETY: invalid BPF_MAP_CREATE call is rejected by lsm/bpf with EPERM
    // before attribute dereference.
    let bpf_rc = unsafe { libc::syscall(libc::SYS_bpf, 0, std::ptr::null::<u8>(), 0) };
    let bpf_err = io::Error::last_os_error().raw_os_error();
    if bpf_rc >= 0 || bpf_err != Some(libc::EPERM) {
        return Err(io::Error::other(format!(
            "BPF LSM did not block bpf() for non-shim task (rc={bpf_rc}, errno={bpf_err:?})"
        )));
    }
    // SAFETY: scalar socket(AF_VSOCK, SOCK_STREAM, 0) probe.
    let vsock_fd =
        unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    let vsock_err = io::Error::last_os_error().raw_os_error();
    if vsock_fd >= 0 {
        // SAFETY: close leaked probe descriptor before failing.
        unsafe { libc::close(vsock_fd) };
        return Err(io::Error::other(
            "BPF LSM did not block AF_VSOCK socket creation for non-shim task",
        ));
    }
    if vsock_err != Some(libc::EPERM) && vsock_err != Some(libc::EAFNOSUPPORT) {
        return Err(io::Error::other(format!(
            "unexpected AF_VSOCK probe errno={vsock_err:?}"
        )));
    }
    Ok(())
}

/// Freezer-qualification canary: arms a periodic `SIGCONT` timer and writes
/// progress bytes until killed. Proves `cgroup.freeze` holds even against a
/// hostile self-resuming workload.
pub fn run_freeze_canary() -> io::Result<()> {
    // SAFETY: zeroed sigevent/itimerspec for timer_create/timer_settime.
    unsafe {
        let mut event: libc::sigevent = std::mem::zeroed();
        event.sigev_notify = libc::SIGEV_SIGNAL;
        event.sigev_signo = libc::SIGCONT;
        let mut timer: libc::timer_t = std::mem::zeroed();
        if libc::timer_create(libc::CLOCK_MONOTONIC, &raw mut event, &raw mut timer) != 0 {
            return Err(io::Error::last_os_error());
        }
        let period = libc::timespec {
            tv_sec: 0,
            tv_nsec: 20_000_000,
        };
        let spec = libc::itimerspec {
            it_interval: period,
            it_value: period,
        };
        if libc::timer_settime(timer, 0, &raw const spec, std::ptr::null_mut()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let mut stdout = io::stdout().lock();
    loop {
        stdout.write_all(b".")?;
        stdout.flush()?;
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Serve SFTP over stdin/stdout inside the placed workload namespaces.
///
/// When `root_fd` is provided, uses the pre-launch pinned workspace directory
/// descriptor inherited from the shim rather than re-resolving `root` inside
/// the workload mount namespace.
#[allow(unsafe_code)]
pub fn run_sftp_helper(root: PathBuf, root_fd: Option<i32>) -> miette::Result<()> {
    use std::os::fd::FromRawFd as _;

    use miette::IntoDiagnostic as _;
    let workspace = match root_fd {
        Some(raw_fd) if raw_fd >= 3 => {
            // SAFETY: `raw_fd` was duped by the shim before execveat exclusively
            // for this helper process. Re-enable CLOEXEC immediately.
            let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw_fd) };
            rustix::io::fcntl_setfd(&owned, rustix::io::FdFlags::CLOEXEC).into_diagnostic()?;
            crate::sftp::WorkspaceRoot::from_owned_fd(owned, root)
        }
        Some(raw_fd) => {
            return Err(miette::miette!(
                "invalid SFTP workspace descriptor {raw_fd}"
            ));
        }
        None => crate::sftp::WorkspaceRoot::open(&root).into_diagnostic()?,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .into_diagnostic()?;
    runtime.block_on(crate::sftp::serve(
        tokio::io::join(tokio::io::stdin(), tokio::io::stdout()),
        Arc::new(workspace),
    ))
}

/// Find a login shell confined to `workload_root`.
#[must_use]
pub fn find_workload_login_shell(workload_root: &Path) -> Option<String> {
    for candidate in ["/bin/bash", "/usr/bin/bash", "/bin/sh", "/usr/bin/sh"] {
        if path_view::is_executable_in_root(workload_root, Path::new(candidate)) {
            return Some(candidate.to_string());
        }
    }
    None
}

/// Detect a login shell inside `workload_root`, defaulting to `/bin/sh`.
#[must_use]
pub fn detect_workload_login_shell(workload_root: &Path) -> String {
    find_workload_login_shell(workload_root).unwrap_or_else(|| "/bin/sh".to_string())
}

/// Read an image-embedded sandbox policy confined to `workload_root`.
/// Result of discovering an image-embedded sandbox policy inside the workload root.
#[derive(Debug, PartialEq, Eq)]
pub enum DiscoveredImagePolicy {
    Found(String),
    Missing,
    Invalid,
}

pub fn discover_workload_image_policy(workload_root: &Path) -> DiscoveredImagePolicy {
    for path in [
        openshell_policy::CONTAINER_POLICY_PATH,
        openshell_policy::LEGACY_CONTAINER_POLICY_PATH,
    ] {
        match path_view::read_to_string_in_root(workload_root, Path::new(path), 1_048_576) {
            Ok(yaml) => return DiscoveredImagePolicy::Found(yaml),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return DiscoveredImagePolicy::Invalid,
        }
    }
    DiscoveredImagePolicy::Missing
}

fn qualify_cgroup_freezer() -> bool {
    let freeze_file = Path::new(WORKLOAD_CGROUP_DIR).join("cgroup.freeze");
    let procs_file = Path::new(WORKLOAD_CGROUP_INIT_DIR).join("cgroup.procs");
    let _ = fs::create_dir_all(WORKLOAD_CGROUP_INIT_DIR);
    if !freeze_file.exists() || !procs_file.exists() {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let Ok(mut child) = Command::new(exe)
        .arg(FREEZE_CANARY_ROLE)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let pid = child.id();
    if fs::write(&procs_file, format!("{pid}\n")).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }
    let Some(mut stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    };
    let mut byte = [0u8; 1];
    if stdout.read_exact(&mut byte).is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }
    // Freeze the cgroup and confirm frozen=1 in cgroup.events.
    if fs::write(&freeze_file, "1\n").is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return false;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut frozen = false;
    while Instant::now() < deadline {
        if let Ok(events) = fs::read_to_string(Path::new(WORKLOAD_CGROUP_DIR).join("cgroup.events"))
            && events.lines().any(|line| line.trim() == "frozen 1")
        {
            frozen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = child.kill();
    let _ = fs::write(&freeze_file, "0\n");
    let _ = child.wait();
    frozen
}

fn qualify_seal_probe() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    Command::new(exe)
        .arg(SEAL_PROBE_ROLE)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// Active privileged (true guest root) runtime owned by `BoundaryServer`.
#[allow(
    clippy::struct_excessive_bools,
    reason = "independently measured startup security checks reported as audit evidence"
)]
pub struct PrivilegedRuntime {
    profile: PrivilegedGuestProfile,
    workload_root: PathBuf,
    separate_workload_root: bool,
    placement: Arc<PrivilegedPlacement>,
    bpf_lsm: Mutex<BpfLsmHandle>,
    providers_stage: ProviderFilesStage,
    bpf_lsm_sealed: bool,
    vsock_blocked: bool,
    bpf_policy_enforced: AtomicBool,
    standing_freeze: bool,
    init_net_isolated: bool,
    seccomp_addfd_send: bool,
    kernel_release: String,
    native_architecture: String,
}

impl PrivilegedRuntime {
    /// Bootstrap the privileged runtime, qualify cgroup freeze, start the
    /// workload namespace holder, arm and freeze the boot-once BPF LSM, and
    /// return the runtime plus the networking `WorkloadLauncher` and `NetworkBroker`.
    pub fn start(
        profile: PrivilegedGuestProfile,
        workload_root: PathBuf,
        protected_control_port: Option<u16>,
    ) -> anyhow::Result<(Arc<Self>, WorkloadLauncher, NetworkBroker)> {
        profile
            .validate()
            .map_err(|e| anyhow::anyhow!("invalid privileged profile: {e}"))?;

        let uid = nix::unistd::geteuid().as_raw();
        if uid != 0 {
            anyhow::bail!("--privileged requires guest root (UID 0), got UID {uid}");
        }

        // Harden the shim process itself before forking anything.
        // SAFETY: PR_SET_DUMPABLE=0 and RLIMIT_CORE=0 are scalar process transitions.
        unsafe {
            if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error().into());
            }
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let _ = libc::setrlimit(libc::RLIMIT_CORE, &raw const zero);
        }

        // Ensure /run/openshell is a dedicated runtime-private tmpfs mount
        // (distinct from its parent `/run` and `/`) so BPF LSM guards it even
        // when `/run` is already a tmpfs or `/` is itself the workload rootfs
        // (e.g. Kata Containers on k8s).
        fs::create_dir_all(RUNTIME_BASE_DIR)?;
        let root_dev_raw = fs::metadata("/")?.dev();
        let parent_dev_raw = fs::metadata("/run").map_or(root_dev_raw, |m| m.dev());
        let runtime_dir_dev = fs::metadata(RUNTIME_BASE_DIR)?.dev();
        if runtime_dir_dev == root_dev_raw || runtime_dir_dev == parent_dev_raw {
            let src = std::ffi::CString::new("tmpfs").expect("static");
            let dst = std::ffi::CString::new(RUNTIME_BASE_DIR).expect("static");
            let opts = std::ffi::CString::new("mode=0700").expect("static");
            // SAFETY: all pointers are NUL-terminated static strings.
            if unsafe {
                libc::mount(
                    src.as_ptr(),
                    dst.as_ptr(),
                    src.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    opts.as_ptr().cast(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        fs::create_dir_all(RUNTIME_TLS_DIR)?;
        // Mount a dedicated tmpfs on `/run/openshell/tls` (distinct from
        // `/run/openshell` `runtime_sb_dev`) so the workload can read CA certs
        // at `/etc/openshell-tls` while BPF LSM denies all access (reads and
        // writes) to `runtime_sb_dev` (`/run/openshell/bootstrap/*`).
        if fs::metadata(RUNTIME_TLS_DIR)?.dev() == fs::metadata(RUNTIME_BASE_DIR)?.dev() {
            let src = std::ffi::CString::new("tmpfs").expect("static");
            let dst = std::ffi::CString::new(RUNTIME_TLS_DIR).expect("static");
            let opts = std::ffi::CString::new("size=256k,mode=0755").expect("static");
            // SAFETY: all pointers are NUL-terminated static strings.
            if unsafe {
                libc::mount(
                    src.as_ptr(),
                    dst.as_ptr(),
                    src.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    opts.as_ptr().cast(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        fs::set_permissions(RUNTIME_TLS_DIR, fs::Permissions::from_mode(0o755))?;
        fs::create_dir_all(RUNTIME_PROVIDERS_DIR)?;
        // Mount a dedicated tmpfs on `/run/openshell/providers` (distinct from
        // `/run/openshell` `runtime_sb_dev`) so managed provider config files
        // are readable at `/run/openshell/providers` inside the workload while
        // BPF LSM seals the mount read-only and noexec even against guest UID 0.
        if fs::metadata(RUNTIME_PROVIDERS_DIR)?.dev() == fs::metadata(RUNTIME_BASE_DIR)?.dev() {
            let src = std::ffi::CString::new("tmpfs").expect("static");
            let dst = std::ffi::CString::new(RUNTIME_PROVIDERS_DIR).expect("static");
            let opts = std::ffi::CString::new("size=2m,mode=0755").expect("static");
            // SAFETY: all pointers are NUL-terminated static strings.
            if unsafe {
                libc::mount(
                    src.as_ptr(),
                    dst.as_ptr(),
                    src.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    opts.as_ptr().cast(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error().into());
            }
        }
        fs::set_permissions(RUNTIME_PROVIDERS_DIR, fs::Permissions::from_mode(0o755))?;
        let providers_stage = ProviderFilesStage::initialize(PathBuf::from(RUNTIME_PROVIDERS_DIR))?;

        let container_root_mode = workload_root == Path::new("/");
        let runtime_root_dev = if container_root_mode {
            0
        } else {
            kernel_dev(root_dev_raw)
        };
        let runtime_sb_dev = kernel_dev(fs::metadata(RUNTIME_BASE_DIR)?.dev());
        let runtime_tls_dev = kernel_dev(fs::metadata(RUNTIME_TLS_DIR)?.dev());
        let runtime_providers_dev = kernel_dev(fs::metadata(RUNTIME_PROVIDERS_DIR)?.dev());
        let workload_root_dev = kernel_dev(fs::metadata(&workload_root)?.dev());
        let state_sb_dev = fs::metadata("/.openshell/state")
            .ok()
            .map(|meta| kernel_dev(meta.dev()))
            .filter(|&dev| dev != workload_root_dev && dev != runtime_sb_dev)
            .unwrap_or(0);
        let proc_sys_ino = fs::metadata("/proc/sys").map_or(0, |meta| meta.ino());
        let proc_sysrq_ino = fs::metadata("/proc/sysrq-trigger").map_or(0, |meta| meta.ino());
        if !container_root_mode && workload_root_dev == runtime_root_dev {
            anyhow::bail!(
                "workload root {} must reside on a separate mount from runtime root /",
                workload_root.display()
            );
        }
        if runtime_sb_dev == workload_root_dev {
            anyhow::bail!(
                "runtime state dir {RUNTIME_BASE_DIR} must reside on a separate mount from workload root {}",
                workload_root.display()
            );
        }

        // Qualify cgroup.freeze before launching workload-hold.
        let has_cgroup_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").exists();
        let standing_freeze = if has_cgroup_v2 {
            qualify_cgroup_freezer()
        } else {
            false
        };
        let (cgroup_sb_dev, freezer_cgroup_ino) =
            if has_cgroup_v2 && let Ok(meta) = fs::metadata(WORKLOAD_CGROUP_DIR) {
                (kernel_dev(meta.dev()), meta.ino())
            } else {
                (0, 0)
            };

        // Measure init_net inode before launching workload-hold in CLONE_NEWNET.
        #[allow(clippy::cast_possible_truncation)]
        let init_net_inum = fs::metadata("/proc/self/ns/net")?.ino() as u32;

        // Spawn workload-hold in its dedicated mount, PID, cgroup, and net namespaces.
        let placement = Arc::new(
            PrivilegedPlacement::start(workload_root.clone(), has_cgroup_v2)
                .map_err(|e| anyhow::anyhow!("start privileged workload namespaces: {e}"))?,
        );
        let init_net_isolated = placement.workload_net_inum() != init_net_inum;
        if !init_net_isolated {
            anyhow::bail!("workload network namespace did not isolate from init_net");
        }

        // Arm and freeze the boot-once BPF LSM seal BEFORE starting any workload code.
        let shim_tgid = std::process::id();
        let mut bpf_lsm = BpfLsmHandle::load_and_seal(SealConfig {
            active: 1,
            shim_tgid,
            holder_tgid: placement.holder_pid(),
            runtime_sb_dev,
            runtime_root_dev,
            runtime_tls_dev,
            state_sb_dev,
            init_net_inum,
            freezer_cgroup_ino,
            cgroup_sb_dev,
            guest_parent_tgid: 0,
            proc_sys_ino,
            proc_sysrq_ino,
            runtime_providers_dev,
            pad: 0,
        })?;
        bpf_lsm.load_system_mounts(placement.holder_pid())?;
        bpf_lsm.spawn_telemetry_reader()?;

        // Actively verify from a non-shim child that BPF LSM blocks bpf() and AF_VSOCK.
        let seal_probe_ok = qualify_seal_probe();
        if !seal_probe_ok {
            anyhow::bail!("post-seal BPF LSM self-probe failed (bpf/AF_VSOCK not blocked)");
        }

        // Qualify seccomp_notify ADDFD support.
        let seccomp_probe = crate::linux::seccomp_notify::probe_notification_api()
            .map_err(|e| anyhow::anyhow!("seccomp_notify qualification failed: {e}"))?;
        let seccomp_addfd_send = seccomp_probe.addfd_send();

        // Start the networking-only seccomp_notify WorkloadLauncher (without
        // PR_SET_NO_NEW_PRIVS) and attach our privileged placement.
        let (launcher, listener) =
            crate::linux::workload_launcher::start_privileged_networking()
                .map_err(|e| anyhow::anyhow!("start privileged workload launcher: {e}"))?;
        let launcher = launcher.with_privileged_placement(Arc::clone(&placement));

        let broker = NetworkBroker::start(listener, protected_control_port)
            .map_err(|e| anyhow::anyhow!("start privileged network broker: {e}"))?;

        let (kernel_release, native_architecture) = read_utsname();

        let runtime = Arc::new(Self {
            profile,
            workload_root,
            separate_workload_root: !container_root_mode,
            placement,
            bpf_lsm: Mutex::new(bpf_lsm),
            providers_stage,
            bpf_lsm_sealed: seal_probe_ok,
            vsock_blocked: seal_probe_ok,
            bpf_policy_enforced: AtomicBool::new(false),
            standing_freeze,
            init_net_isolated,
            seccomp_addfd_send,
            kernel_release,
            native_architecture,
        });

        Ok((runtime, launcher, broker))
    }

    #[must_use]
    pub fn workload_root(&self) -> &Path {
        &self.workload_root
    }

    #[must_use]
    pub fn placement(&self) -> &Arc<PrivilegedPlacement> {
        &self.placement
    }

    #[must_use]
    pub const fn standing_freeze(&self) -> bool {
        self.standing_freeze
    }

    /// Apply or live-reload `filesystem_policy` rules in the BPF LSM maps.
    pub fn apply_policy(&self, policy: &SandboxPolicy, workdir: &str) -> anyhow::Result<usize> {
        let mut lsm = self
            .bpf_lsm
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Resolve through the holder so paths see the workload's own mounts.
        let holder_root = PathBuf::from(format!("/proc/{}/root", self.placement.holder_pid()));
        let rules = lsm.apply_policy(&holder_root, policy, workdir)?;
        self.bpf_policy_enforced.store(true, Ordering::Release);
        Ok(rules)
    }

    /// Write supervisor CA certificate and bundle into `/run/openshell/tls`
    /// (visible read-only at `/etc/openshell-tls` inside the workload).
    pub fn install_ca_material(
        &self,
        cert_pem: &[u8],
        bundle_pem: &[u8],
    ) -> io::Result<(PathBuf, PathBuf)> {
        fs::create_dir_all(RUNTIME_TLS_DIR)?;
        let cert_path = Path::new(RUNTIME_TLS_DIR).join("ca.crt");
        let bundle_path = Path::new(RUNTIME_TLS_DIR).join("ca-bundle.crt");
        write_atomic(&cert_path, cert_pem, 0o644)?;
        write_atomic(&bundle_path, bundle_pem, 0o644)?;
        Ok((
            Path::new(WORKLOAD_TLS_DIR).join("ca.crt"),
            Path::new(WORKLOAD_TLS_DIR).join("ca-bundle.crt"),
        ))
    }

    /// Stage a complete generation of non-secret managed provider config files
    /// outside the published `/run/openshell/providers` symlink tree.
    ///
    /// Call [`StagedProviderGeneration::commit`] to flip `providers` atomically
    /// to the staged generation, or drop the guard to clean up without
    /// altering the currently published generation.
    pub fn stage_provider_files(
        &self,
        files: &HashMap<String, String>,
    ) -> io::Result<StagedProviderGeneration<'_>> {
        self.providers_stage.stage(files)
    }

    /// Stage and atomically publish a complete generation of non-secret
    /// managed provider config files.
    pub fn install_provider_files(&self, files: &HashMap<String, String>) -> io::Result<usize> {
        self.stage_provider_files(files)?.commit()
    }

    /// Freeze the runtime-owned workload cgroup. Returns `true` if frozen.
    pub fn freeze_workload(&self) -> bool {
        if !self.standing_freeze {
            return false;
        }
        let freeze_file = Path::new(WORKLOAD_CGROUP_DIR).join("cgroup.freeze");
        if fs::write(&freeze_file, "1\n").is_err() {
            return false;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if let Ok(events) =
                fs::read_to_string(Path::new(WORKLOAD_CGROUP_DIR).join("cgroup.events"))
                && events.lines().any(|line| line.trim() == "frozen 1")
            {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        false
    }

    /// Thaw the runtime-owned workload cgroup.
    pub fn thaw_workload(&self) {
        if self.standing_freeze {
            let _ = fs::write(Path::new(WORKLOAD_CGROUP_DIR).join("cgroup.freeze"), "0\n");
        }
    }

    /// Kill every process in the workload cgroup (and terminate the holder).
    pub fn kill_workload(&self) {
        let kill_file = Path::new(WORKLOAD_CGROUP_DIR).join("cgroup.kill");
        if kill_file.exists() {
            let _ = fs::write(&kill_file, "1\n");
        }
        self.thaw_workload();
        self.placement.terminate_holder();
    }

    /// Build the confirmation audit evidence validated by the supervisor.
    #[must_use]
    pub fn audit_evidence(&self, broker_healthy: bool) -> PrivilegedSandboxAuditEvidence {
        // SAFETY: PR_GET_DUMPABLE reads one scalar process property.
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) } != 0;
        // SAFETY: zeroed rlimit struct populated by getrlimit(RLIMIT_CORE).
        let core_limit_zero = unsafe {
            let mut rl: libc::rlimit = std::mem::zeroed();
            libc::getrlimit(libc::RLIMIT_CORE, &raw mut rl) == 0 && rl.rlim_cur == 0
        };
        PrivilegedSandboxAuditEvidence {
            profile: self.profile,
            runtime_uid: nix::unistd::geteuid().as_raw(),
            workload_uid: 0,
            sandbox_dumpable: dumpable,
            core_limit_zero,
            native_architecture: self.native_architecture.clone(),
            kernel_release: self.kernel_release.clone(),
            separate_workload_root: self.separate_workload_root,
            bpf_lsm_sealed: self.bpf_lsm_sealed,
            bpf_policy_enforced: self.bpf_policy_enforced.load(Ordering::Acquire),
            init_net_isolated: self.init_net_isolated,
            vsock_blocked: self.vsock_blocked,
            network_mediation: broker_healthy,
            seccomp_addfd_send: self.seccomp_addfd_send,
            standing_freeze: self.standing_freeze,
            landlock_applied: false,
        }
    }
}

fn write_atomic(path: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing file name"))?;
    let tmp = path.with_file_name(format!(".{name}.tmp"));
    let mut file = File::create(&tmp)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)
}

const PROVIDER_GENERATIONS_DIR: &str = ".generations";
const PROVIDER_PUBLISHED_LINK: &str = "providers";
const PROVIDER_STAGING_LINK: &str = ".providers.next";

/// Manages generation-switched publication of managed provider config files
/// inside a dedicated read-only `tmpfs` mounted at `/run/openshell`.
pub struct ProviderFilesStage {
    base_dir: PathBuf,
    next_generation: Mutex<u64>,
}

/// A fully staged provider-file generation ready for atomic publication.
///
/// Dropping without calling [`Self::commit`] removes the staged generation
/// directory and temporary symlink without modifying the published set.
pub struct StagedProviderGeneration<'a> {
    base_dir: &'a Path,
    gen_name: String,
    gen_dir: PathBuf,
    next_link: PathBuf,
    file_count: usize,
    guard: MutexGuard<'a, u64>,
    committed: bool,
}

impl ProviderFilesStage {
    /// Initialize `base_dir` with an empty generation (`g0`) and publish
    /// `providers -> .generations/g0`.
    pub fn initialize(base_dir: PathBuf) -> io::Result<Self> {
        let stage = Self {
            base_dir,
            next_generation: Mutex::new(0),
        };
        stage.stage(&HashMap::new())?.commit()?;
        Ok(stage)
    }

    /// Validate and stage a complete provider-file generation under
    /// `.generations/g<N>` plus a temporary symlink `.providers.next`.
    pub fn stage(
        &self,
        files: &HashMap<String, String>,
    ) -> io::Result<StagedProviderGeneration<'_>> {
        self.stage_with_writer(files, write_readonly_file)
    }

    pub(crate) fn stage_with_writer<F>(
        &self,
        files: &HashMap<String, String>,
        mut writer: F,
    ) -> io::Result<StagedProviderGeneration<'_>>
    where
        F: FnMut(&Path, &[u8]) -> io::Result<()>,
    {
        crate::provider_files::ProviderFiles::validate(files)?;
        let guard = self
            .next_generation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let gen_id = *guard;
        let gen_name = format!("g{gen_id}");
        let generations_root = self.base_dir.join(PROVIDER_GENERATIONS_DIR);
        let gen_dir = generations_root.join(&gen_name);
        let next_link = self.base_dir.join(PROVIDER_STAGING_LINK);

        fs::create_dir_all(&generations_root)?;
        fs::set_permissions(&generations_root, fs::Permissions::from_mode(0o755))?;
        let _ = fs::remove_dir_all(&gen_dir);
        let _ = fs::remove_file(&next_link);
        fs::create_dir(&gen_dir)?;
        fs::set_permissions(&gen_dir, fs::Permissions::from_mode(0o755))?;

        let prefix = format!("{WORKLOAD_PROVIDERS_DIR}/");
        // Deterministic ordering keeps failure injection and diagnostics stable.
        let mut entries: Vec<(&String, &String)> = files.iter().collect();
        entries.sort_unstable_by_key(|(a, _)| *a);

        let populate = (|| -> io::Result<()> {
            for (guest_path, content) in &entries {
                let suffix = guest_path.strip_prefix(&prefix).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "provider file escapes managed root",
                    )
                })?;
                let (provider, name) = suffix.split_once('/').ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "provider file must name a provider and file",
                    )
                })?;
                let provider_dir = gen_dir.join(provider);
                fs::create_dir_all(&provider_dir)?;
                fs::set_permissions(&provider_dir, fs::Permissions::from_mode(0o755))?;
                writer(&provider_dir.join(name), content.as_bytes())?;
            }
            let rel_target = Path::new(PROVIDER_GENERATIONS_DIR).join(&gen_name);
            symlink(&rel_target, &next_link)?;
            Ok(())
        })();

        if let Err(error) = populate {
            let _ = fs::remove_file(&next_link);
            let _ = fs::remove_dir_all(&gen_dir);
            return Err(error);
        }

        Ok(StagedProviderGeneration {
            base_dir: &self.base_dir,
            gen_name,
            gen_dir,
            next_link,
            file_count: entries.len(),
            guard,
            committed: false,
        })
    }
}

impl StagedProviderGeneration<'_> {
    /// Atomically switch `providers` to the staged generation and prune older
    /// generation directories.
    pub fn commit(mut self) -> io::Result<usize> {
        let published = self.base_dir.join(PROVIDER_PUBLISHED_LINK);
        fs::rename(&self.next_link, &published)?;
        *self.guard = self.guard.saturating_add(1);
        self.committed = true;

        let generations_root = self.base_dir.join(PROVIDER_GENERATIONS_DIR);
        if let Ok(entries) = fs::read_dir(&generations_root) {
            for entry in entries.flatten() {
                if entry.file_name().to_string_lossy() != self.gen_name {
                    let _ = fs::remove_dir_all(entry.path());
                }
            }
        }
        Ok(self.file_count)
    }
}

impl Drop for StagedProviderGeneration<'_> {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.next_link);
            let _ = fs::remove_dir_all(&self.gen_dir);
        }
    }
}

pub(crate) fn write_readonly_file(path: &Path, content: &[u8]) -> io::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o444))
}

fn read_utsname() -> (String, String) {
    // SAFETY: zeroed utsname passed to libc::uname.
    unsafe {
        let mut uts: libc::utsname = std::mem::zeroed();
        if libc::uname(&raw mut uts) != 0 {
            return ("unknown".to_string(), std::env::consts::ARCH.to_string());
        }
        let to_str = |buf: &[libc::c_char]| {
            let bytes: Vec<u8> = buf
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c.to_ne_bytes()[0])
                .collect();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        (to_str(&uts.release), to_str(&uts.machine))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_workload_image_policy_supports_canonical_legacy_and_fail_closed_errors() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(
            discover_workload_image_policy(root.path()),
            DiscoveredImagePolicy::Missing
        );

        // Sole legacy policy is returned when canonical path is absent.
        let legacy = root.path().join("etc/navigator/policy.yaml");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        fs::write(&legacy, "version: 1\n").unwrap();
        assert_eq!(
            discover_workload_image_policy(root.path()),
            DiscoveredImagePolicy::Found("version: 1\n".to_string())
        );

        // Oversized canonical policy (> 1 MiB) fails closed as Invalid.
        let canonical = root.path().join("etc/openshell/policy.yaml");
        fs::create_dir_all(canonical.parent().unwrap()).unwrap();
        fs::write(&canonical, "a".repeat(1_048_577)).unwrap();
        assert_eq!(
            discover_workload_image_policy(root.path()),
            DiscoveredImagePolicy::Invalid
        );

        // Unreadable canonical policy (e.g. a directory) fails closed as Invalid.
        fs::remove_file(&canonical).unwrap();
        fs::create_dir(&canonical).unwrap();
        assert_eq!(
            discover_workload_image_policy(root.path()),
            DiscoveredImagePolicy::Invalid
        );

        // Valid canonical policy wins over legacy.
        fs::remove_dir(&canonical).unwrap();
        fs::write(&canonical, "version: 1\n# canonical\n").unwrap();
        assert_eq!(
            discover_workload_image_policy(root.path()),
            DiscoveredImagePolicy::Found("version: 1\n# canonical\n".to_string())
        );
    }

    #[test]
    fn provider_files_stage_publishes_atomically_and_preserves_prior_generation_on_failure() {
        let root = tempfile::tempdir().unwrap();
        let stage = ProviderFilesStage::initialize(root.path().to_path_buf()).unwrap();
        let published = root.path().join(PROVIDER_PUBLISHED_LINK);

        // Initial generation includes valid names resembling staging names.
        let initial = HashMap::from([
            (
                "/run/openshell/providers/acme/client.toml".to_string(),
                "endpoint = \"a\"\n".to_string(),
            ),
            (
                "/run/openshell/providers/acme/.client.toml.tmp".to_string(),
                "staging-lookalike-a\n".to_string(),
            ),
            (
                "/run/openshell/providers/old/.providers.next".to_string(),
                "old\n".to_string(),
            ),
        ]);
        assert_eq!(stage.stage(&initial).unwrap().commit().unwrap(), 3);
        assert_eq!(
            fs::read_to_string(published.join("acme/client.toml")).unwrap(),
            "endpoint = \"a\"\n"
        );
        assert_eq!(
            fs::read_to_string(published.join("acme/.client.toml.tmp")).unwrap(),
            "staging-lookalike-a\n"
        );
        assert_eq!(
            fs::read_to_string(published.join("old/.providers.next")).unwrap(),
            "old\n"
        );
        assert_eq!(
            fs::metadata(published.join("acme/client.toml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o444
        );

        // Inject an I/O failure while staging the second file of the next
        // generation; the entire published generation must stay intact.
        let failing_update = HashMap::from([
            (
                "/run/openshell/providers/acme/client.toml".to_string(),
                "endpoint = \"partial\"\n".to_string(),
            ),
            (
                "/run/openshell/providers/acme/.client.toml.tmp".to_string(),
                "partial-2\n".to_string(),
            ),
        ]);
        let mut writes = 0_usize;
        let err = stage
            .stage_with_writer(&failing_update, |path, content| {
                writes += 1;
                if writes == 2 {
                    return Err(io::Error::other("injected staging write failure"));
                }
                write_readonly_file(path, content)
            })
            .err()
            .expect("second file write failure must fail staging");
        assert!(err.to_string().contains("injected staging write failure"));
        assert!(!root.path().join(PROVIDER_STAGING_LINK).exists());
        assert_eq!(
            fs::read_to_string(published.join("acme/client.toml")).unwrap(),
            "endpoint = \"a\"\n"
        );
        assert_eq!(
            fs::read_to_string(published.join("acme/.client.toml.tmp")).unwrap(),
            "staging-lookalike-a\n"
        );
        assert_eq!(
            fs::read_to_string(published.join("old/.providers.next")).unwrap(),
            "old\n"
        );

        // Dropping a staged generation without committing also preserves the
        // published generation and removes the staged directory.
        let updated = HashMap::from([
            (
                "/run/openshell/providers/acme/client.toml".to_string(),
                "endpoint = \"b\"\n".to_string(),
            ),
            (
                "/run/openshell/providers/acme/.client.toml.tmp".to_string(),
                "staging-lookalike-b\n".to_string(),
            ),
        ]);
        {
            let _aborted = stage.stage(&updated).unwrap();
        }
        assert_eq!(
            fs::read_to_string(published.join("acme/client.toml")).unwrap(),
            "endpoint = \"a\"\n"
        );

        // Committing the generation switches all files atomically and prunes
        // previous generations.
        assert_eq!(stage.stage(&updated).unwrap().commit().unwrap(), 2);
        assert_eq!(
            fs::read_to_string(published.join("acme/client.toml")).unwrap(),
            "endpoint = \"b\"\n"
        );
        assert_eq!(
            fs::read_to_string(published.join("acme/.client.toml.tmp")).unwrap(),
            "staging-lookalike-b\n"
        );
        assert!(!published.join("old").exists());
        let gen_dirs: Vec<_> = fs::read_dir(root.path().join(PROVIDER_GENERATIONS_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(gen_dirs.len(), 1);

        // Clearing all provider files publishes an empty generation cleanly.
        assert_eq!(stage.stage(&HashMap::new()).unwrap().commit().unwrap(), 0);
        assert!(!published.join("acme").exists());
    }
}
