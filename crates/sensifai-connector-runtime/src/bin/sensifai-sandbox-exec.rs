//! Trusted pre-exec Linux isolation trampoline executed inside bubblewrap.
//!
//! Responsibilities:
//! 1. Read immutable sealed sandbox config JSON.
//! 2. Optionally run an in-netns single-port loopback <-> broker-UDS bridge as PID 1
//!    (with `PR_SET_DUMPABLE=0`) when explicit OT simulator endpoints are authorized.
//! 3. In the connector child: sweep extra FDs (`>=3`), set `RLIMIT_CORE=0`,
//!    `RLIMIT_NOFILE`, `RLIMIT_FSIZE`, `PR_SET_PDEATHSIG=SIGKILL`, apply Landlock FS + Net rules,
//!    set `PR_SET_NO_NEW_PRIVS=1`, install Seccomp-BPF filter, and `execve` without a shell.

use std::ffi::CString;
use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;

use sensifai_connector_runtime::linux_abi::{
    apply_landlock, apply_no_new_privs, apply_process_rlimits, apply_seccomp_bpf,
    close_unneeded_fds,
};
use sensifai_connector_runtime::sandbox::SandboxExecConfig;

fn start_in_netns_forwarders(cfg: &SandboxExecConfig) -> Result<(), String> {
    if cfg.ot_forwarders.is_empty() {
        return Ok(());
    }
    // Prevent child from inspecting PID 1 memory via /proc/1/mem
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    for spec in &cfg.ot_forwarders {
        let bind_addr = format!("127.0.0.1:{}", spec.local_bind_port);
        let listener = TcpListener::bind(&bind_addr)
            .map_err(|e| format!("bind sandbox OT listener `{bind_addr}`: {e}"))?;
        let uds_path = spec.sandbox_bridge_uds.clone();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(());
            for incoming in listener.incoming() {
                let Ok(mut tcp) = incoming else { continue };
                let _ = tcp.set_nodelay(true);
                let uds_path_inner = uds_path.clone();
                thread::spawn(move || {
                    if let Ok(mut uds) = UnixStream::connect(&uds_path_inner) {
                        let Ok(mut tcp_r) = tcp.try_clone() else {
                            return;
                        };
                        let Ok(mut uds_r) = uds.try_clone() else {
                            return;
                        };
                        let t1 = thread::spawn(move || {
                            let _ = std::io::copy(&mut tcp_r, &mut uds);
                            let _ = uds.shutdown(std::net::Shutdown::Write);
                        });
                        let _ = std::io::copy(&mut uds_r, &mut tcp);
                        let _ = tcp.shutdown(std::net::Shutdown::Write);
                        let _ = t1.join();
                    }
                });
            }
        });
        let _ = rx.recv();
    }
    Ok(())
}

fn lock_and_exec_connector(cfg: &SandboxExecConfig) -> ! {
    close_unneeded_fds(&[]);
    if let Err(e) = apply_process_rlimits(cfg.max_open_files, cfg.max_fsize_bytes) {
        eprintln!("sensifai-sandbox-exec rlimit error: {e}");
        std::process::exit(111);
    }

    let ro: Vec<PathBuf> = cfg.landlock_ro_paths.iter().map(PathBuf::from).collect();
    let rw: Vec<PathBuf> = cfg.landlock_rw_paths.iter().map(PathBuf::from).collect();
    if let Err(e) = apply_landlock(
        &ro,
        &rw,
        &cfg.allowed_tcp_ports,
        cfg.require_net_port_enforcement,
    ) {
        eprintln!("sensifai-sandbox-exec landlock error: {e}");
        std::process::exit(112);
    }

    if let Err(e) = apply_no_new_privs() {
        eprintln!("sensifai-sandbox-exec no_new_privs error: {e}");
        std::process::exit(113);
    }

    if let Err(e) = apply_seccomp_bpf(cfg.allow_udp_dns) {
        eprintln!("sensifai-sandbox-exec seccomp error: {e}");
        std::process::exit(114);
    }

    let c_exec = CString::new(cfg.connector_exec_path.as_str()).expect("valid exec path");
    let mut c_args: Vec<CString> = Vec::with_capacity(1 + cfg.connector_args.len());
    c_args.push(c_exec.clone());
    for a in &cfg.connector_args {
        c_args.push(CString::new(a.as_str()).expect("valid arg"));
    }
    let c_envs: Vec<CString> = cfg
        .clean_env
        .iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")).expect("valid env"))
        .collect();

    let mut argv_ptrs: Vec<*const libc::c_char> = c_args.iter().map(|s| s.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());
    let mut env_ptrs: Vec<*const libc::c_char> = c_envs.iter().map(|s| s.as_ptr()).collect();
    env_ptrs.push(std::ptr::null());

    unsafe {
        libc::execve(c_exec.as_ptr(), argv_ptrs.as_ptr(), env_ptrs.as_ptr());
    }
    eprintln!(
        "sensifai-sandbox-exec execve `{}` failed: {}",
        cfg.connector_exec_path,
        std::io::Error::last_os_error()
    );
    std::process::exit(115);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cfg_path = args
        .windows(2)
        .find(|w| w[0] == "--config")
        .map(|w| w[1].clone())
        .unwrap_or_else(|| "/sensifai/etc/sandbox.json".to_string());

    let mut raw = Vec::new();
    if let Err(e) = fs::File::open(&cfg_path).and_then(|mut f| f.read_to_end(&mut raw)) {
        eprintln!("sensifai-sandbox-exec cannot read `{cfg_path}`: {e}");
        std::process::exit(110);
    }
    let cfg: SandboxExecConfig = serde_json::from_slice(&raw).unwrap_or_else(|e| {
        eprintln!("sensifai-sandbox-exec invalid config JSON: {e}");
        std::process::exit(110);
    });

    if cfg.ot_forwarders.is_empty() {
        lock_and_exec_connector(&cfg);
    }

    if let Err(e) = start_in_netns_forwarders(&cfg) {
        eprintln!("sensifai-sandbox-exec forwarder startup error: {e}");
        std::process::exit(116);
    }

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        eprintln!(
            "sensifai-sandbox-exec fork failed: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(117);
    }
    if pid == 0 {
        lock_and_exec_connector(&cfg);
    }

    // Parent PID 1 inside private PID namespace waits for child connector exit and mirrors code.
    let mut status: libc::c_int = 0;
    loop {
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        if waited < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            std::process::exit(118);
        }
        break;
    }
    if libc::WIFEXITED(status) {
        std::process::exit(libc::WEXITSTATUS(status));
    }
    if libc::WIFSIGNALED(status) {
        std::process::exit(128 + libc::WTERMSIG(status));
    }
    std::process::exit(119);
}
