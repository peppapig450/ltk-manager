#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""External WadAlign worker for ltk-manager (Proof of Concept).

Reuses Rose's `injection/wadalign` package directly without importing Rose's UI,
LCU/Pengu hooks, or skin-unlocking logic. Only requires:
    numpy, xxhash, zstandard  (and pyyaml if a mod uses GameData YAML edits)

Modes:
  1. Standalone CLI (test immediately without rebuilding ltk-manager):
       python wadalign_worker.py apply --game-dir "C:\\Riot Games\\League of Legends\\Game" mod1.modpkg
       python wadalign_worker.py apply --game-dir "C:\\Riot Games\\League of Legends\\Game" --overlay-dir "<overlay_root>"
       python wadalign_worker.py status
       python wadalign_worker.py restore --game-dir "C:\\Riot Games\\League of Legends\\Game"

  2. ltk-manager PatcherHost wire-protocol mode (invoked via LTK_PATCHER_HOST):
       python wadalign_worker.py host --game-dir "C:\\Riot Games\\League of Legends\\Game"
"""

from __future__ import annotations

import argparse
import gzip
import logging
import os
import signal
import sys
import tempfile
import threading
import time
import types
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Bootstrap Rose's `injection.wadalign` + `utils.core.modpkg` cleanly
# ---------------------------------------------------------------------------

def _default_rose_dir() -> Path:
    env = os.environ.get("ROSE_DIR")
    if env:
        return Path(env)
    # Default layout: <workspace>/ltk-manager/scripts/wadalign_worker.py -> <workspace>/Rose
    return Path(__file__).resolve().parents[2] / "Rose"


def _default_state_dir() -> Path:
    env = os.environ.get("LTK_WADALIGN_STATE_DIR")
    if env:
        return Path(env)
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        return base / "ltk-manager" / "wadalign-poc"
    return Path.home() / ".local" / "share" / "ltk-manager" / "wadalign-poc"


def _default_game_dir() -> Optional[Path]:
    env = os.environ.get("LTK_GAME_DIR")
    if env:
        return _normalize_game_dir(Path(env))
    candidates = [
        Path(r"C:\Riot Games\League of Legends\Game"),
        Path(r"D:\Riot Games\League of Legends\Game"),
    ]
    for c in candidates:
        if (c / "DATA" / "FINAL" / "Global.wad.client").is_file():
            return c
    return None


def _normalize_game_dir(path: Path) -> Path:
    """Accept either `<League>` or `<League>/Game` and return `<League>/Game`."""
    if (path / "DATA" / "FINAL").is_dir():
        return path
    if (path / "Game" / "DATA" / "FINAL").is_dir():
        return path / "Game"
    return path


def _setup_stderr_logger(verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("wadalign_worker")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s", "%H:%M:%S"))
        logger.addHandler(handler)
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    logger.propagate = False
    return logger


def _bootstrap_rose(rose_dir: Path, verbose: bool = False) -> logging.Logger:
    """Expose Rose's `injection.wadalign` and `utils.core.modpkg` without
    executing Rose's top-level `injection/__init__.py` or `utils/core/logging.py`
    (which pull in Rose's config, urllib3, Qt, etc.)."""
    rose_dir = rose_dir.resolve()
    wadalign_dir = rose_dir / "injection" / "wadalign"
    if not (wadalign_dir / "build.py").is_file():
        raise FileNotFoundError(
            f"Could not find Rose's wadalign package at {wadalign_dir}. "
            f"Pass --rose-dir or set ROSE_DIR."
        )

    logger = _setup_stderr_logger(verbose=verbose)

    def _make_pkg(name: str, path: Path) -> types.ModuleType:
        mod = types.ModuleType(name)
        mod.__path__ = [str(path)]
        mod.__package__ = name
        sys.modules[name] = mod
        return mod

    if str(rose_dir) not in sys.path:
        sys.path.insert(0, str(rose_dir))

    # Stub parent packages so Python resolves submodules directly without running
    # Rose's app-level __init__.py files.
    if "utils" not in sys.modules:
        _make_pkg("utils", rose_dir / "utils")
    if "utils.core" not in sys.modules:
        _make_pkg("utils.core", rose_dir / "utils" / "core")
    if "utils.core.logging" not in sys.modules:
        log_mod = types.ModuleType("utils.core.logging")
        log_mod.get_logger = lambda name="wadalign_worker": logger  # type: ignore[attr-defined]
        sys.modules["utils.core.logging"] = log_mod
    if "injection" not in sys.modules:
        _make_pkg("injection", rose_dir / "injection")

    return logger


# ---------------------------------------------------------------------------
# Overlay directory -> temporary .fantome ZIP (only changed/added WAD chunks)
# ---------------------------------------------------------------------------

def _index_game_wads(final_dir: Path) -> Dict[str, Path]:
    """Map lowercased relative path under DATA/FINAL (and basename fallback) -> Path."""
    by_rel: Dict[str, Path] = {}
    for p in final_dir.rglob("*.wad.client"):
        if p.is_file():
            rel = p.relative_to(final_dir).as_posix().lower()
            by_rel[rel] = p
    return by_rel


def _find_overlay_final_dir(overlay_dir: Path) -> Path:
    """Locate DATA/FINAL inside an ltk-manager overlay_root (case-insensitive)."""
    for candidate in (overlay_dir / "DATA" / "FINAL", overlay_dir / "data" / "final"):
        if candidate.is_dir():
            return candidate
    for child in overlay_dir.iterdir() if overlay_dir.is_dir() else []:
        if child.is_dir() and child.name.lower() == "data":
            for sub in child.iterdir():
                if sub.is_dir() and sub.name.lower() == "final":
                    return sub
    return overlay_dir


def _decompress_wad_chunk(raw: bytes, chunk_type: int, zstd_decompress) -> Optional[bytes]:
    if chunk_type == 0:
        return raw
    if chunk_type == 1:
        return gzip.decompress(raw)
    if chunk_type == 3:
        return zstd_decompress(raw)
    if chunk_type == 4:
        # Sub-chunked zstd: try streaming decompress; if it's a subchunk table
        # that can't be read directly, return None so caller logs and skips.
        try:
            return zstd_decompress(raw)
        except Exception:
            return None
    return None


def overlay_to_fantome(
    overlay_dir: Path,
    final_dir: Path,
    out_zip: Path,
    log: logging.Logger,
) -> Tuple[int, int]:
    """Diff `overlay_dir`'s WADs against `final_dir` and pack only changed/added
    chunks into a folder-layout `.fantome` zip (`WAD/<WadName>/<hash>`).

    Returns (changed_wads, changed_chunks).
    """
    from injection.wadalign.wad import cached_toc, decompress, wad_toc_file

    overlay_final = _find_overlay_final_dir(overlay_dir)
    if not overlay_final.is_dir():
        raise FileNotFoundError(f"Overlay directory does not exist: {overlay_dir}")

    game_wads = _index_game_wads(final_dir)
    by_name: Dict[str, Path] = {p.name.lower(): p for p in game_wads.values()}

    changed_wads = 0
    changed_chunks = 0

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_STORED) as zf:
        for overlay_wad in sorted(overlay_final.rglob("*.wad.client")):
            if not overlay_wad.is_file():
                continue
            rel = overlay_wad.relative_to(overlay_final).as_posix().lower()
            game_wad = game_wads.get(rel) or by_name.get(overlay_wad.name.lower())
            if game_wad is None:
                log.warning(f"[OVERLAY] No matching game WAD for {rel}; skipping")
                continue

            _, overlay_toc = wad_toc_file(str(overlay_wad))
            game_toc = cached_toc(str(game_wad))

            diffs = []
            for ph, ent in overlay_toc.items():
                g_ent = game_toc.get(ph)
                if g_ent is None or ent["ck"] != g_ent["ck"] or ent["usz"] != g_ent["usz"]:
                    diffs.append((ph, ent))

            if not diffs:
                continue

            changed_wads += 1
            wad_name = game_wad.name
            with open(overlay_wad, "rb") as f:
                for ph, ent in diffs:
                    f.seek(ent["off"])
                    raw = f.read(ent["csz"])
                    data = _decompress_wad_chunk(raw, ent["type"], decompress)
                    if data is None:
                        log.warning(
                            f"[OVERLAY] Skipping unsupported chunk type {ent['type']} "
                            f"for {wad_name} hash {ph:016x}"
                        )
                        continue
                    zf.writestr(f"WAD/{wad_name}/{ph:016x}", data)
                    changed_chunks += 1

    log.info(
        f"[OVERLAY] Diffed {overlay_final}: {changed_chunks} changed/added chunk(s) "
        f"across {changed_wads} WAD(s)"
    )
    return changed_wads, changed_chunks


# ---------------------------------------------------------------------------
# Build / Apply / Restore wrappers around Rose's WadAlign
# ---------------------------------------------------------------------------

def apply_packages(
    game_dir: Path,
    state_dir: Path,
    packages: List[Path],
    map_id: int,
    log: logging.Logger,
) -> bool:
    from injection.wadalign.build import PatchBuilder
    from injection.wadalign.patch import PatchStore

    final_dir = game_dir / "DATA" / "FINAL"
    if not (final_dir / "Global.wad.client").is_file():
        raise FileNotFoundError(f"Global.wad.client not found under {final_dir}")

    store = PatchStore(state_dir)
    if store.applied():
        log.info("[WORKER] Restoring previously applied patch before building...")
        if not store.restore(final_dir=final_dir):
            raise RuntimeError("Could not restore previous patch (is League still running?)")

    t0 = time.perf_counter()
    builder = PatchBuilder(
        final_dir=final_dir,
        map_id=map_id,
        cache_dir=state_dir / "cache",
        index_dir=state_dir / "index",
        plan_dir=state_dir / "plans",
    )

    # Mirror Rose's add_all order: shared/global mods first, then champion packages.
    base_pkgs = [p for p in packages if not builder.is_champion_package(p)]
    champ_pkgs = [p for p in packages if builder.is_champion_package(p)]

    placed_count = 0
    if base_pkgs:
        results = builder.add_base(base_pkgs)
        placed_count += sum(1 for ok in results if ok)
    builder.reserve_map_bin()
    for p in champ_pkgs:
        if builder.add(p):
            placed_count += 1

    if not builder.skins:
        log.error("[WORKER] None of the supplied mod packages could be placed")
        return False

    patch = builder.patch()
    t_build = time.perf_counter() - t0

    t1 = time.perf_counter()
    store.apply(patch)
    t_apply = time.perf_counter() - t1

    log.info(
        f"[WORKER] Applied {placed_count}/{len(packages)} package(s): "
        f"{patch.size:,} B across {len(patch.wads)} WAD(s) "
        f"(build {t_build:.2f}s, write {t_apply * 1000:.0f} ms)"
    )
    return True


def restore_patch(game_dir: Optional[Path], state_dir: Path, log: logging.Logger) -> bool:
    from injection.wadalign.patch import PatchStore

    final_dir = (game_dir / "DATA" / "FINAL") if game_dir else None
    store = PatchStore(state_dir)
    if not store.applied():
        log.info("[WORKER] No patch currently applied")
        return True
    ok = store.restore(final_dir=final_dir)
    if ok:
        log.info("[WORKER] Restored game WADs to original bytes")
    else:
        log.warning("[WORKER] Some WADs could not be restored yet (file in use?)")
    return ok


# ---------------------------------------------------------------------------
# Windows game process detection (no psutil dependency)
# ---------------------------------------------------------------------------

def _find_league_game_pids() -> List[int]:
    """Return PIDs of running `League of Legends.exe` processes on Windows."""
    if sys.platform != "win32":
        return []
    import ctypes
    from ctypes import wintypes

    TH32CS_SNAPPROCESS = 0x00000002
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == INVALID_HANDLE_VALUE:
        return []

    pids: List[int] = []
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        if kernel32.Process32FirstW(snap, ctypes.byref(entry)):
            while True:
                if entry.szExeFile.lower() == "league of legends.exe":
                    pids.append(int(entry.th32ProcessID))
                if not kernel32.Process32NextW(snap, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snap)
    return pids


# ---------------------------------------------------------------------------
# ltk-manager PatcherHost stdin/stdout wire protocol
# ---------------------------------------------------------------------------

class _HostProtocolServer:
    """Implements ltk-manager's external PatcherHost line protocol:

    Inbound (stdin):
      config loglevel <N>
      config flags <N>
      config prefix <overlay_root>
      start scan | start passive
      stop

    Outbound (stdout):
      ok <ts> <msg>
      status <ts> <injecting|injected|waiting|exited|failed> <msg>
      error <ts> <msg>
    """

    def __init__(self, game_dir: Path, state_dir: Path, map_id: int, log: logging.Logger):
        self.game_dir = game_dir
        self.state_dir = state_dir
        self.map_id = map_id
        self.log = log
        self._t0 = time.monotonic()
        self._out_lock = threading.Lock()
        self._prefix: Optional[Path] = None
        self._stop_event = threading.Event()
        self._watch_thread: Optional[threading.Thread] = None
        self._temp_dir: Optional[tempfile.TemporaryDirectory] = None

    def _ts(self) -> str:
        return f"{time.monotonic() - self._t0:.6f}"

    def _emit(self, line: str) -> None:
        with self._out_lock:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    def emit_ok(self, msg: str) -> None:
        self._emit(f"ok {self._ts()} {msg}")

    def emit_status(self, state: str, msg: str) -> None:
        self._emit(f"status {self._ts()} {state} {msg}")

    def emit_error(self, msg: str) -> None:
        self._emit(f"error {self._ts()} {msg}")

    def _stop_watcher(self) -> None:
        self._stop_event.set()
        if self._watch_thread and self._watch_thread.is_alive():
            self._watch_thread.join(timeout=15.0)
        self._watch_thread = None

    def _cleanup_temp(self) -> None:
        if self._temp_dir is not None:
            try:
                self._temp_dir.cleanup()
            except OSError:
                pass
            self._temp_dir = None

    def _apply_from_overlay(self) -> bool:
        assert self._prefix is not None
        self._cleanup_temp()
        self._temp_dir = tempfile.TemporaryDirectory(prefix="ltk_wadalign_")
        fantome_path = Path(self._temp_dir.name) / "overlay.fantome"
        _, chunks = overlay_to_fantome(
            self._prefix, self.game_dir / "DATA" / "FINAL", fantome_path, self.log
        )
        if chunks == 0:
            self.log.info("[HOST] Overlay has no modified chunks; nothing to patch")
            return True
        return apply_packages(
            self.game_dir, self.state_dir, [fantome_path], self.map_id, self.log
        )

    def _watch_loop(self) -> None:
        """Apply patch, watch for League of Legends.exe start/exit, restore after exit."""
        try:
            # Wait if a previous game is still closing before writing WADs
            while _find_league_game_pids() and not self._stop_event.is_set():
                time.sleep(0.5)
            if self._stop_event.is_set():
                return

            ok = self._apply_from_overlay()
            if not ok:
                self.emit_status("failed", "WadAlign could not place any mod chunks")
                return

            self.emit_status("waiting", "WadAlign patch applied; waiting for game")

            game_was_running = False
            while not self._stop_event.is_set():
                pids = _find_league_game_pids()
                if pids and not game_was_running:
                    game_was_running = True
                    self.emit_status("injecting", f"game detected (pid {pids[0]})")
                    self.emit_status("injected", "WadAlign active on disk")
                    self.emit_status("waiting", "waiting for game exit")
                elif not pids and game_was_running:
                    game_was_running = False
                    restore_patch(self.game_dir, self.state_dir, self.log)
                    self.emit_status("exited", "game exited and WADs restored")
                    if not self._stop_event.is_set():
                        # Re-apply for the next game in the same session
                        if not self._apply_from_overlay():
                            self.emit_status("failed", "WadAlign re-apply failed")
                            return
                        self.emit_status("waiting", "WadAlign patch re-applied; waiting for game")
                time.sleep(0.5)
        except Exception as e:  # noqa: BLE001
            self.log.exception("[HOST] WadAlign session failed")
            self.emit_status("failed", str(e))
        finally:
            # Always restore on stop/exit (wait briefly if game is still closing)
            for _ in range(20):
                if not _find_league_game_pids():
                    break
                time.sleep(0.25)
            try:
                restore_patch(self.game_dir, self.state_dir, self.log)
            except Exception as e:  # noqa: BLE001
                self.log.error(f"[HOST] Restore failed during teardown: {e}")
            self._cleanup_temp()

    def serve(self) -> int:
        # Recover anything left over from a previous crash
        try:
            restore_patch(self.game_dir, self.state_dir, self.log)
        except Exception as e:  # noqa: BLE001
            self.log.warning(f"[HOST] Startup restore warning: {e}")

        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split(" ", 2)
            cmd = parts[0].lower()

            if cmd == "config" and len(parts) >= 3:
                key, val = parts[1].lower(), parts[2]
                if key == "prefix":
                    self._prefix = Path(val.rstrip("\\/"))
                    self.emit_ok("config prefix set")
                elif key == "loglevel":
                    try:
                        lvl = int(val)
                        self.log.setLevel(logging.DEBUG if lvl >= 0x20 else logging.INFO)
                    except ValueError:
                        pass
                    self.emit_ok("config loglevel set")
                elif key == "flags":
                    self.emit_ok("config flags set")
                else:
                    self.emit_error(f"unknown config key: {key}")

            elif cmd == "start":
                if self._prefix is None:
                    self.emit_error("config prefix must be set before start")
                    continue
                self._stop_watcher()
                self._stop_event.clear()
                self.emit_ok("start accepted")
                self._watch_thread = threading.Thread(
                    target=self._watch_loop, name="WadAlignHostWatch", daemon=True
                )
                self._watch_thread.start()

            elif cmd == "stop":
                self._stop_watcher()
                self.emit_ok("stopped")

            else:
                self.emit_error(f"unknown command: {line}")

        # Stdin closed -> clean teardown
        self._stop_watcher()
        return 0


# ---------------------------------------------------------------------------
# CLI entrypoint
# ---------------------------------------------------------------------------

def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="External WadAlign worker for ltk-manager (reuses Rose's injection/wadalign)."
    )
    parser.add_argument("--rose-dir", type=Path, default=_default_rose_dir(),
                        help="Path to the Rose repository (default: $ROSE_DIR or ../../Rose)")
    parser.add_argument("--state-dir", type=Path, default=_default_state_dir(),
                        help="Directory for originals.pack, applied.json, cache, index, plans")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable debug logging")

    sub = parser.add_subparsers(dest="command", required=True)

    p_apply = sub.add_parser("apply", help="Build and apply aligned WAD patch on disk")
    p_apply.add_argument("--game-dir", type=Path, default=_default_game_dir(),
                         help="Path to League of Legends/Game directory")
    p_apply.add_argument("--map-id", type=int, default=11,
                         help="Map ID for donor audio/map rules (11=SR, 12=ARAM; default: 11)")
    p_apply.add_argument("--overlay-dir", type=Path, default=None,
                         help="Path to an ltk-manager built overlay directory")
    p_apply.add_argument("packages", nargs="*", type=Path,
                         help="Mod package files (.modpkg, .fantome, .zip)")

    p_restore = sub.add_parser("restore", help="Restore original WAD bytes on disk")
    p_restore.add_argument("--game-dir", type=Path, default=_default_game_dir(),
                           help="Path to League of Legends/Game directory")

    sub.add_parser("status", help="Show whether a WadAlign patch is currently applied")

    p_host = sub.add_parser("host", help="Run ltk-manager PatcherHost stdin/stdout protocol")
    p_host.add_argument("--game-dir", type=Path, default=_default_game_dir(),
                        help="Path to League of Legends/Game directory")
    p_host.add_argument("--map-id", type=int, default=11,
                        help="Map ID for donor rules (11=SR, 12=ARAM; default: 11)")

    args = parser.parse_args(argv)
    log = _bootstrap_rose(args.rose_dir, verbose=args.verbose)

    if args.command == "status":
        from injection.wadalign.patch import PatchStore
        store = PatchStore(args.state_dir)
        if store.applied():
            skins = store.applied_skins()
            print(f"APPLIED ({len(skins)} package(s)): {', '.join(skins)}")
        else:
            print("CLEAN (no patch applied)")
        return 0

    if args.command == "restore":
        game_dir = _normalize_game_dir(args.game_dir) if args.game_dir else None
        ok = restore_patch(game_dir, args.state_dir, log)
        return 0 if ok else 1

    if args.game_dir is None:
        log.error("League Game directory not found. Pass --game-dir or set LTK_GAME_DIR.")
        return 2
    game_dir = _normalize_game_dir(args.game_dir)

    if args.command == "apply":
        if _find_league_game_pids():
            log.error("League of Legends.exe is running; close it before patching WADs.")
            return 1

        packages: List[Path] = [p.resolve() for p in args.packages]
        temp_ctx = None
        try:
            if args.overlay_dir is not None:
                temp_ctx = tempfile.TemporaryDirectory(prefix="ltk_wadalign_")
                fantome_path = Path(temp_ctx.name) / "overlay.fantome"
                _, chunks = overlay_to_fantome(
                    args.overlay_dir, game_dir / "DATA" / "FINAL", fantome_path, log
                )
                if chunks > 0:
                    packages.append(fantome_path)
            if not packages:
                log.error("No packages or changed overlay chunks to apply.")
                return 2
            ok = apply_packages(game_dir, args.state_dir, packages, args.map_id, log)
            return 0 if ok else 1
        finally:
            if temp_ctx is not None:
                temp_ctx.cleanup()

    if args.command == "host":
        server = _HostProtocolServer(game_dir, args.state_dir, args.map_id, log)

        def _handle_sig(_signum, _frame):
            server._stop_watcher()
            sys.exit(0)

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, _handle_sig)
            except (ValueError, OSError):
                pass
        return server.serve()

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
