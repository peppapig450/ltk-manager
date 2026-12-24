//! Native in-place WadAlign session runner for [`PatcherThread`](super::PatcherThread).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ltk_manager_base::config::Config;
use ltk_manager_base::error::{AppError, AppResult};
use ltk_manager_base::utils::game::GameDir;
use ltk_manager_runtime::launcher::is_game_running;
use ltk_manager_runtime::patcher::injector::{InjectorEvent, SessionEnd};
use ltk_manager_runtime::patcher::refresh::OverlayRefresh;
use ltk_manager_runtime::patcher::session::SessionObserver;

use ltk_wadalign::{PatchStore, build_patch_from_files, diff_overlay_wads};

const POLL_INTERVAL: Duration = Duration::from_millis(250);
const APPLY_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const RESTORE_LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// Returns `true` when the native WadAlign backend should be used.
///
/// Enabled by default unless `LTK_PATCHER_HOST` is set (to use an external host) or
/// `LTK_WADALIGN_NATIVE` is explicitly disabled (`0`, `false`, `no`, or `off`).
pub fn is_native_wadalign_enabled() -> bool {
    if std::env::var_os("LTK_PATCHER_HOST").is_some() {
        return false;
    }
    match std::env::var("LTK_WADALIGN_NATIVE") {
        Ok(v) => !matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "no" | "off"
        ),
        Err(_) => true,
    }
}

/// Runs one native WadAlign patching session against `overlay_root`.
///
/// Diffs `overlay_root` against `Game/DATA/FINAL`, aligns modified chunks into the game's
/// WADs in place, watches for `League of Legends.exe` start and exit, and restores original
/// bytes on game exit, refresh, or stop.
pub fn run_wadalign_session(
    config: &Config,
    overlay_root: &Path,
    stop_flag: &AtomicBool,
    refresh: &OverlayRefresh,
    observer: &Arc<SessionObserver>,
    on_active: impl FnOnce(),
) -> AppResult<SessionEnd> {
    let game_dir = GameDir::resolve(config)?;
    let final_dir = game_dir.path().join("DATA").join("FINAL");
    let state_dir = resolve_state_dir(overlay_root);
    let store = PatchStore::new(state_dir);

    let cancelled = || stop_flag.load(Ordering::SeqCst);

    while is_game_running() && !cancelled() {
        thread::sleep(POLL_INTERVAL);
    }

    if cancelled() {
        observer.session_stopped();
        return Ok(SessionEnd::Stopped);
    }

    restore_or_log(&store, &final_dir, &cancelled)?;

    let apply_once = || -> AppResult<bool> {
        let files = diff_overlay_wads(overlay_root, &final_dir)
            .map_err(|e| AppError::Other(format!("WadAlign overlay diff failed: {e}")))?;

        if files.is_empty() {
            tracing::info!("Overlay has no changed WAD chunks; nothing to align");
            return Ok(false);
        }

        let (mut patch, report) =
            build_patch_from_files(&final_dir, files, vec!["ltk-overlay".to_string()])
                .map_err(|e| AppError::Other(format!("WadAlign build failed: {e}")))?;

        tracing::info!(
            own_slot = report.placed_own_slot,
            borrowed = report.placed_borrowed,
            split_bins = report.split_bins,
            unplaced = report.unplaced.len(),
            bytes = patch.total_bytes(),
            wads = patch.wads.len(),
            "Built native WadAlign patch"
        );
        for item in &report.unplaced {
            tracing::warn!(chunk = %item, "WadAlign could not place chunk");
        }

        if patch.wads.is_empty() {
            return Err(AppError::Other(
                "WadAlign could not place any modified chunks into the game's WADs".to_string(),
            ));
        }

        store.keep_originals(&mut patch);
        store
            .apply(&patch, APPLY_LOCK_TIMEOUT, &cancelled)
            .map_err(|e| AppError::Other(format!("WadAlign apply failed: {e}")))?;
        Ok(true)
    };

    apply_once()?;
    on_active();
    observer.observe(InjectorEvent::Scanning);

    let mut game_open = false;
    let outcome: AppResult<SessionEnd> = loop {
        if cancelled() {
            break Ok(SessionEnd::Stopped);
        }

        if refresh.is_due(Instant::now()) {
            if !game_open {
                break Ok(SessionEnd::Refresh);
            }
            if refresh.defer_to_game_end() {
                observer.observe(InjectorEvent::OverlayDeferred);
            }
        }

        let running = is_game_running();
        if running && !game_open {
            game_open = true;
            observer.observe(InjectorEvent::GameFound);
            observer.observe(InjectorEvent::GameAttached { pid: None });
        } else if !running && game_open {
            game_open = false;
            observer.observe(InjectorEvent::GameExited);
            restore_or_log(&store, &final_dir, &|| false)?;

            if refresh.is_due(Instant::now()) {
                break Ok(SessionEnd::Refresh);
            }
            if cancelled() {
                break Ok(SessionEnd::Stopped);
            }

            if let Err(e) = apply_once() {
                break Err(e);
            }
            observer.observe(InjectorEvent::Scanning);
        }

        thread::sleep(POLL_INTERVAL);
    };

    // Always restore original game WADs before leaving the session.
    let deadline = Instant::now() + Duration::from_secs(10);
    while is_game_running() && Instant::now() < deadline {
        thread::sleep(POLL_INTERVAL);
    }

    if matches!(outcome, Ok(SessionEnd::Stopped)) {
        observer.session_stopped();
    }

    restore_or_log(&store, &final_dir, &|| false)?;
    outcome
}

fn resolve_state_dir(overlay_root: &Path) -> PathBuf {
    if let Ok(custom) = std::env::var("LTK_WADALIGN_STATE_DIR") {
        return PathBuf::from(custom);
    }
    overlay_root
        .parent()
        .unwrap_or(overlay_root)
        .join("wadalign")
}

fn restore_or_log(
    store: &PatchStore,
    final_dir: &Path,
    cancelled: &dyn Fn() -> bool,
) -> AppResult<()> {
    if !store.is_applied() {
        return Ok(());
    }
    match store.restore(RESTORE_LOCK_TIMEOUT, cancelled, Some(final_dir)) {
        Ok(true) => {
            tracing::info!("Restored game WADs to original bytes");
            Ok(())
        }
        Ok(false) => Err(AppError::Other(
            "Some game WADs could not be restored yet because they are in use".to_string(),
        )),
        Err(e) => Err(AppError::Other(format!("WadAlign restore failed: {e}"))),
    }
}
