//! In-place WAD archive alignment and transactional patching for LTK Manager.
//!
//! Aligns modified chunks into the game's existing `.wad.client` slots while preserving every
//! archive's header, table of contents, file size and `XXH3_64` chunk checksums.

pub mod error;
pub mod patch;
pub mod placer;
pub mod propbin;
pub mod textures;
pub mod wad;
pub mod xxh3_align;

pub use error::{Error, Result};
pub use patch::{OriginalsPack, Patch, PatchSlot, PatchStore, PatchedWad};
pub use placer::{PlacementReport, build_patch_from_files};
pub use wad::{ModFile, Toc, TocEntry, diff_overlay_wads};
