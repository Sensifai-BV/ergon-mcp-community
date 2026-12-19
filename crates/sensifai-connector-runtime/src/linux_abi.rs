//! Low-level Linux kernel isolation ABI helpers:
//! - Kernel capability probing (Landlock ABI, Seccomp-BPF, cgroup v2 delegated controllers, bwrap)
//! - Direct delegated cgroup v2 leaf management (cpu.max, memory.max, memory.swap.max=0, pids.max, cgroup.kill)
//! - Process RLIMIT_CORE=0, RLIMIT_NOFILE, PR_SET_NO_NEW_PRIVS, PR_SET_PDEATHSIG, FD cleanup
//! - Landlock ABI v1-v8 path + TCP port ruleset enforcement
//! - Seccomp-BPF syscall and socket type filtering

use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::RuntimeError;

// Landlock constants matching `/usr/include/linux/landlock.h`
const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

pub const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
pub const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
pub const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
pub const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
pub const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
pub const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
pub const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
pub const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
pub const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
pub const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
pub const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
pub const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
pub const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
pub const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;
pub const LANDLOCK_ACCESS_FS_IOCTL_DEV: u64 = 1 << 15;

pub const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
pub const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

// Seccomp-BPF constants from `/usr/include/linux/{seccomp,audit,filter}.h`
#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

#[cfg(target_arch = "x86_64")]
const EXPECTED_AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const EXPECTED_AUDIT_ARCH: u32 = 0xc000_00b7;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelCapabilities {
    pub landlock_abi: i32,
    pub seccomp_filter_supported: bool,
    pub bwrap_path: Option<PathBuf>,
    pub cgroup_v2_delegated_dir: Option<PathBuf>,
    pub cgroup_controllers: Vec<String>,
    pub has_cap_net_admin: bool,
    pub apparmor_restrict_userns: bool,
}

pub fn probe_kernel_isolation() -> KernelCapabilities {
    let landlock_abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    } as i32;

    // Check Seccomp filter availability via PR_GET_SECCOMP or /proc/self/status Seccomp field
    let seccomp_filter_supported = fs::read_to_string("/proc/self/status")
        .map(|s| s.lines().any(|l| l.starts_with("Seccomp:")))
        .unwrap_or(false);

    let bwrap_path = ["/usr/bin/bwrap", "/bin/bwrap"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file());

    let (cgroup_v2_delegated_dir, cgroup_controllers) = detect_writable_cgroup_slice();

    let has_cap_net_admin = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("CapEff:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|hex_str| u64::from_str_radix(hex_str, 16).ok())
        })
        .map(|cap_eff| (cap_eff & (1u64 << 12)) != 0) // CAP_NET_ADMIN = bit 12
        .unwrap_or(false);

    let apparmor_restrict_userns =
        fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .map(|v| v.trim() == "1")
            .unwrap_or(false);

    KernelCapabilities {
        landlock_abi,
        seccomp_filter_supported,
        bwrap_path,
        cgroup_v2_delegated_dir,
        cgroup_controllers,
        has_cap_net_admin,
        apparmor_restrict_userns,
    }
}

fn detect_writable_cgroup_slice() -> (Option<PathBuf>, Vec<String>) {
    let Ok(proc_cg) = fs::read_to_string("/proc/self/cgroup") else {
        return (None, Vec::new());
    };
    let Some(rel) = proc_cg
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::trim)
    else {
        return (None, Vec::new());
    };
    let current = PathBuf::from("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
    let Some(slice_dir) = current.parent() else {
        return (None, Vec::new());
    };
    let controllers: Vec<String> = fs::read_to_string(slice_dir.join("cgroup.subtree_control"))
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();

    // Test writability cleanly with a unique probe dir inside the parent slice
    let probe = slice_dir.join(format!("sensifai-probe-{}.scope", unsafe {
        libc::getpid()
    }));
    let writable = if fs::create_dir(&probe).is_ok() {
        let _ = fs::remove_dir(&probe);
        true
    } else {
        false
    };
    if writable {
        (Some(slice_dir.to_path_buf()), controllers)
    } else {
        (None, controllers)
    }
}

/// Active delegated cgroup v2 leaf enforcing CPU, RAM, zero swap, and PIDs ceiling.
#[derive(Debug)]
pub struct CgroupV2Leaf {
    pub path: PathBuf,
}

impl CgroupV2Leaf {
    pub fn create_and_configure(
        parent_slice: &Path,
        scope_name: &str,
        memory_bytes: u64,
        cpu_percent: u32,
        max_pids: u32,
    ) -> Result<Self, RuntimeError> {
        let leaf_path = parent_slice.join(format!("{scope_name}.scope"));
        fs::create_dir(&leaf_path).map_err(|e| {
            RuntimeError::IsolationUnavailable(format!(
                "failed to create cgroup v2 leaf `{}`: {e}",
                leaf_path.display()
            ))
        })?;

        let write_ctrl = |file: &str, val: String| -> Result<(), RuntimeError> {
            let p = leaf_path.join(file);
            fs::write(&p, val).map_err(|e| {
                RuntimeError::IsolationUnavailable(format!(
                    "failed configuring cgroup v2 `{}`: {e}",
                    p.display()
                ))
            })
        };

        let setup_res = (|| -> Result<(), RuntimeError> {
            write_ctrl("memory.max", format!("{memory_bytes}\n"))?;
            let swap_file = leaf_path.join("memory.swap.max");
            if swap_file.exists() {
                // Best-effort swap=0 when swap accounting enabled
                write_ctrl("memory.swap.max", "0\n".into())?;
            }
            write_ctrl("pids.max", format!("{max_pids}\n"))?;
            let period_us: u64 = 100_000;
            let quota_us = (u64::from(cpu_percent.clamp(1, 400)) * period_us) / 100;
            write_ctrl("cpu.max", format!("{quota_us} {period_us}\n"))?;
            Ok(())
        })();

        if let Err(e) = setup_res {
            let _ = fs::remove_dir(&leaf_path);
            return Err(e);
        }

        Ok(Self { path: leaf_path })
    }

    pub fn attach_pid(&self, pid: u32) -> Result<(), RuntimeError> {
        fs::write(self.path.join("cgroup.procs"), format!("{pid}\n")).map_err(|e| {
            RuntimeError::IsolationUnavailable(format!(
                "failed assigning pid {pid} into cgroup `{}`: {e}",
                self.path.display()
            ))
        })
    }

    pub fn read_memory_current(&self) -> Option<u64> {
        fs::read_to_string(self.path.join("memory.current"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
    }

    pub fn read_cpu_throttled(&self) -> Option<(u64, u64)> {
        let content = fs::read_to_string(self.path.join("cpu.stat")).ok()?;
        let mut nr = 0u64;
        let mut usec = 0u64;
        for line in content.lines() {
            if let Some(v) = line.strip_prefix("nr_throttled ") {
                nr = v.trim().parse().unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("throttled_usec ") {
                usec = v.trim().parse().unwrap_or(0);
            }
        }
        Some((nr, usec))
    }

    pub fn kill_and_cleanup(&self) {
        let kill_file = self.path.join("cgroup.kill");
        if kill_file.exists() {
            let _ = fs::write(&kill_file, "1\n");
        }
        for _ in 0..10 {
            if fs::remove_dir(&self.path).is_ok() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
}

impl Drop for CgroupV2Leaf {
    fn drop(&mut self) {
        self.kill_and_cleanup();
    }
}

/// Applies strict RLIMIT_CORE=0, RLIMIT_NOFILE, RLIMIT_FSIZE, and PR_SET_PDEATHSIG=SIGKILL.
pub fn apply_process_rlimits(
    max_open_files: u64,
    max_fsize_bytes: u64,
) -> Result<(), RuntimeError> {
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
            return Err(RuntimeError::IsolationUnavailable(format!(
                "PR_SET_PDEATHSIG failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::setrlimit(libc::RLIMIT_CORE, &zero) != 0 {
            return Err(RuntimeError::IsolationUnavailable(format!(
                "RLIMIT_CORE=0 failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let nofile = libc::rlimit {
            rlim_cur: max_open_files,
            rlim_max: max_open_files,
        };
        if libc::setrlimit(libc::RLIMIT_NOFILE, &nofile) != 0 {
            return Err(RuntimeError::IsolationUnavailable(format!(
                "RLIMIT_NOFILE={max_open_files} failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let fsize = libc::rlimit {
            rlim_cur: max_fsize_bytes,
            rlim_max: max_fsize_bytes,
        };
        if libc::setrlimit(libc::RLIMIT_FSIZE, &fsize) != 0 {
            return Err(RuntimeError::IsolationUnavailable(format!(
                "RLIMIT_FSIZE={max_fsize_bytes} failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

/// Closes all open FDs `>= 3` except explicitly preserved FDs.
pub fn close_unneeded_fds(keep_fds: &[i32]) {
    if let Ok(entries) = fs::read_dir("/proc/self/fd") {
        let mut to_close = Vec::new();
        for entry in entries.flatten() {
            if let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>()
                && fd >= 3
                && !keep_fds.contains(&fd)
            {
                to_close.push(fd);
            }
        }
        for fd in to_close {
            unsafe {
                libc::close(fd);
            }
        }
    }
}

pub fn apply_no_new_privs() -> Result<(), RuntimeError> {
    let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if rc != 0 {
        return Err(RuntimeError::IsolationUnavailable(format!(
            "PR_SET_NO_NEW_PRIVS failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Applies Landlock ABI v1+ FS rules and ABI v4+ TCP port rules (fail-closed if ABI insufficient).
pub fn apply_landlock(
    ro_paths: &[PathBuf],
    rw_paths: &[PathBuf],
    allowed_tcp_connect_ports: &[u16],
    require_net_port_enforcement: bool,
) -> Result<i32, RuntimeError> {
    let abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    } as i32;
    if abi <= 0 {
        return Err(RuntimeError::IsolationUnavailable(
            "kernel Landlock unavailable".into(),
        ));
    }
    if require_net_port_enforcement && abi < 4 {
        return Err(RuntimeError::IsolationUnavailable(format!(
            "Landlock ABI v4+ required for TCP port rules (found ABI v{abi})"
        )));
    }

    let mut fs_handled: u64 = LANDLOCK_ACCESS_FS_EXECUTE
        | LANDLOCK_ACCESS_FS_WRITE_FILE
        | LANDLOCK_ACCESS_FS_READ_FILE
        | LANDLOCK_ACCESS_FS_READ_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_DIR
        | LANDLOCK_ACCESS_FS_REMOVE_FILE
        | LANDLOCK_ACCESS_FS_MAKE_CHAR
        | LANDLOCK_ACCESS_FS_MAKE_DIR
        | LANDLOCK_ACCESS_FS_MAKE_REG
        | LANDLOCK_ACCESS_FS_MAKE_SOCK
        | LANDLOCK_ACCESS_FS_MAKE_FIFO
        | LANDLOCK_ACCESS_FS_MAKE_BLOCK
        | LANDLOCK_ACCESS_FS_MAKE_SYM;
    if abi >= 2 {
        fs_handled |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        fs_handled |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    if abi >= 5 {
        fs_handled |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    }

    let net_handled = if abi >= 4 {
        LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP
    } else {
        0
    };

    let attr = LandlockRulesetAttr {
        handled_access_fs: fs_handled,
        handled_access_net: net_handled,
        scoped: 0,
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    } as i32;
    if ruleset_fd < 0 {
        return Err(RuntimeError::IsolationUnavailable(format!(
            "landlock_create_ruleset failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let res = (|| -> Result<(), RuntimeError> {
        let ro_file_mask = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE;
        let ro_dir_mask = ro_file_mask | LANDLOCK_ACCESS_FS_READ_DIR;
        for p in ro_paths {
            if p.exists() {
                add_landlock_path_rule(ruleset_fd, p, ro_dir_mask, ro_file_mask)?;
            }
        }

        let mut rw_file_mask = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE;
        if abi >= 3 {
            rw_file_mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
        }
        let rw_dir_mask = rw_file_mask
            | LANDLOCK_ACCESS_FS_READ_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_FILE
            | LANDLOCK_ACCESS_FS_MAKE_REG
            | LANDLOCK_ACCESS_FS_MAKE_SOCK
            | LANDLOCK_ACCESS_FS_MAKE_DIR
            | LANDLOCK_ACCESS_FS_REMOVE_DIR;
        for p in rw_paths {
            if p.exists() {
                add_landlock_path_rule(ruleset_fd, p, rw_dir_mask, rw_file_mask)?;
            }
        }

        if abi >= 4 {
            for port in allowed_tcp_connect_ports {
                let npa = LandlockNetPortAttr {
                    allowed_access: LANDLOCK_ACCESS_NET_CONNECT_TCP,
                    port: u64::from(*port),
                };
                let rc = unsafe {
                    libc::syscall(
                        SYS_LANDLOCK_ADD_RULE,
                        ruleset_fd,
                        LANDLOCK_RULE_NET_PORT,
                        &npa as *const LandlockNetPortAttr,
                        0u32,
                    )
                };
                if rc != 0 {
                    return Err(RuntimeError::IsolationUnavailable(format!(
                        "landlock_add_rule(NET_PORT={port}) failed: {}",
                        std::io::Error::last_os_error()
                    )));
                }
            }
        }

        let rc = unsafe { libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
        if rc != 0 {
            return Err(RuntimeError::IsolationUnavailable(format!(
                "landlock_restrict_self failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    })();

    unsafe {
        libc::close(ruleset_fd);
    }
    res?;
    Ok(abi)
}

fn add_landlock_path_rule(
    ruleset_fd: i32,
    path: &Path,
    dir_mask: u64,
    file_mask: u64,
) -> Result<(), RuntimeError> {
    let f = fs::OpenOptions::new().read(true).open(path).map_err(|e| {
        RuntimeError::IoContext(format!("open landlock rule `{}`: {e}", path.display()))
    })?;
    let is_dir = f.metadata().map(|m| m.is_dir()).unwrap_or(false);
    let rule = LandlockPathBeneathAttr {
        allowed_access: if is_dir { dir_mask } else { file_mask },
        parent_fd: f.as_raw_fd(),
    };
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            &rule as *const LandlockPathBeneathAttr,
            0u32,
        )
    };
    if rc != 0 {
        return Err(RuntimeError::IsolationUnavailable(format!(
            "landlock_add_rule(PATH_BENEATH={}) failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Installs an irreversible Seccomp-BPF filter blocking high-risk syscalls and
/// unauthorized socket families/types (`AF_PACKET`, IP `SOCK_RAW`, and IP `SOCK_DGRAM`
/// when `allow_udp_dns == false`). Requires `PR_SET_NO_NEW_PRIVS` beforehand.
pub fn apply_seccomp_bpf(allow_udp_dns: bool) -> Result<(), RuntimeError> {
    let stmt = |code: u16, k: u32| SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    };
    let jump = |code: u16, jt: u8, jf: u8, k: u32| SockFilter { code, jt, jf, k };

    let mut prog: Vec<SockFilter> = Vec::with_capacity(64);
    // 1. Strict architecture verification
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, 4));
    prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, EXPECTED_AUDIT_ARCH));
    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

    // 2. Load syscall nr
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, 0));

    // 3. Unconditionally deny dangerous kernel / escape / ptrace syscalls
    let denied_syscalls: &[u32] = &[
        libc::SYS_ptrace as u32,
        libc::SYS_process_vm_readv as u32,
        libc::SYS_process_vm_writev as u32,
        libc::SYS_kexec_load as u32,
        libc::SYS_mount as u32,
        libc::SYS_umount2 as u32,
        libc::SYS_swapon as u32,
        libc::SYS_reboot as u32,
        libc::SYS_init_module as u32,
        libc::SYS_finit_module as u32,
        libc::SYS_bpf as u32,
        libc::SYS_perf_event_open as u32,
        libc::SYS_userfaultfd as u32,
        libc::SYS_keyctl as u32,
        libc::SYS_add_key as u32,
        libc::SYS_request_key as u32,
        libc::SYS_setns as u32,
        libc::SYS_unshare as u32,
    ];
    for &nr in denied_syscalls {
        prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, nr));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO_EPERM));
    }

    // 4. Inspect `socket(domain, type, protocol)`: deny AF_PACKET + IP RAW + IP UDP (if !allow_udp_dns)
    let tail_allow_offset: u8 = if allow_udp_dns { 9 } else { 11 };
    prog.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        0,
        tail_allow_offset,
        libc::SYS_socket as u32,
    ));
    // domain = args[0] at offset 16
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, 16));
    prog.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        0,
        1,
        libc::AF_PACKET as u32,
    ));
    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO_EPERM));
    // Only filter SOCK_RAW / SOCK_DGRAM on AF_INET(2) or AF_INET6(10)
    prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, libc::AF_INET as u32));
    prog.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        0,
        if allow_udp_dns { 4 } else { 6 },
        libc::AF_INET6 as u32,
    ));
    // type = args[1] at offset 24; mask with 0xf
    prog.push(stmt(BPF_LD | BPF_W | BPF_ABS, 24));
    prog.push(stmt(BPF_ALU | BPF_AND | BPF_K, 0x0f));
    prog.push(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, libc::SOCK_RAW as u32));
    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO_EPERM));
    if !allow_udp_dns {
        prog.push(jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            0,
            1,
            libc::SOCK_DGRAM as u32,
        ));
        prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ERRNO_EPERM));
    }

    prog.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    let rc = unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog,
        )
    };
    if rc != 0 {
        return Err(RuntimeError::IsolationUnavailable(format!(
            "PR_SET_SECCOMP(FILTER) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
