//! Error types returned by WAD alignment, placement and on-disk patching.

use std::path::PathBuf;

/// Result alias for `ltk-wadalign` operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors produced while aligning chunks, placing mod files or writing game WADs.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Closed-form `XXH3_64` solver could not fit a window in the target slot.
    #[error("xxh3 alignment failed: {0}")]
    Alignment(String),

    /// WAD header or table of contents failed validation.
    #[error("invalid WAD archive '{path}': {reason}")]
    InvalidWad { path: PathBuf, reason: String },

    /// PROP v3 binary failed parsing or serialization.
    #[error("invalid PROP binary: {0}")]
    InvalidProp(String),

    /// Game WAD already contains a skippable-frame patch whose record was lost.
    #[error("game archive '{0}' already contains an untracked patch and requires a game repair")]
    GameFilesPatched(PathBuf),

    /// Another process (such as League or antivirus) holds a lock on a game WAD.
    #[error("game archive '{0}' is in use by another process")]
    WadLocked(PathBuf),

    /// Saved original bytes or applied-patch record are missing or corrupted.
    #[error("applied patch record cannot be used: {0}")]
    PatchRecordLost(String),

    /// Patch apply or restore failed for a non-lock reason.
    #[error("patch operation failed: {0}")]
    Patch(String),

    /// Caller cancelled an in-progress build or write.
    #[error("operation cancelled")]
    Cancelled,

    /// Underlying filesystem I/O error.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}
