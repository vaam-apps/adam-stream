//! The process is not dumpable (adam-rs ADR 0109 decision 2): no core file, and no same-user process may attach to it or
//! read its memory through `/proc`. Linux only; elsewhere the call says it did nothing.

use crate::error::LeafError;

/// Marks the process not dumpable. Call it first thing in `main`, before the key is made. Returns `true` when the
/// kernel took it, `false` on a system that has no such setting.
///
/// # Errors
/// [`LeafError::Key`] when Linux refuses.
pub fn forbid_memory_dumps() -> Result<bool, LeafError> {
    #[cfg(target_os = "linux")]
    {
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .map_err(|_| LeafError::Key("PR_SET_DUMPABLE refused"))?;
        Ok(true)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(false)
    }
}
