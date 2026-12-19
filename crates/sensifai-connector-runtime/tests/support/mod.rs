//! Shared, hermetic fixture resolution for runtime integration tests.
//!
//! Rules:
//! - Binaries of this package come from `CARGO_BIN_EXE_*` (correct for any `CARGO_TARGET_DIR`
//!   and profile), never from a hard-coded `<repo>/target/debug` path.
//! - Binaries of sibling workspace packages are resolved next to the running test executable
//!   (`<target>/<profile>/`), so they follow `CARGO_TARGET_DIR` and the active profile.
//! - Tests that need host isolation privileges, external fixtures or Docker are `#[ignore]`d
//!   and run explicitly via `scripts/ci/run-sandbox-and-sil-tests.sh`. Once selected they FAIL
//!   on a missing prerequisite; they never print "skip" and return green.
#![allow(dead_code)]

use std::path::PathBuf;

pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("crate lives at <root>/crates/<name>")
        .to_path_buf()
}

/// The trusted sandbox trampoline built from this package.
pub fn sandbox_exec() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sensifai-sandbox-exec"))
}

/// `<target>/<profile>/` of the running test binary (`<target>/<profile>/deps/<test>`).
pub fn target_profile_dir() -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    exe.parent()
        .and_then(|deps| deps.parent())
        .expect("test binary lives in <target>/<profile>/deps")
        .to_path_buf()
}

/// A binary from another workspace package, built in the same target dir and profile.
pub fn workspace_bin(bin: &str, package: &str) -> PathBuf {
    let path = target_profile_dir().join(bin);
    assert!(
        path.is_file(),
        "missing `{}`: build it first with `cargo build -p {package} --bin {bin}` (same profile and CARGO_TARGET_DIR)",
        path.display()
    );
    path
}

/// A pre-built external fixture (separate Cargo workspace or Go module).
pub fn external_fixture(candidates: &[&str], build_hint: &str) -> PathBuf {
    let root = workspace_root();
    candidates
        .iter()
        .map(|c| root.join(c))
        .find(|p| p.is_file())
        .unwrap_or_else(|| {
            panic!("missing fixture (tried {candidates:?}): {build_hint}");
        })
}

/// Fail loudly when an explicitly selected (ignored) test lacks its opt-in environment.
pub fn require_opt_in(var: &str) {
    assert_eq!(
        std::env::var(var).ok().as_deref(),
        Some("1"),
        "{var}=1 is required for this test (it needs live lab infrastructure); \
         run it via scripts/ci/run-sandbox-and-sil-tests.sh"
    );
}
