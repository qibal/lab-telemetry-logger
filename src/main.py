# Program Utama Perekam Telemetri Laboratorium Komputer v3.1 (1-File EXE -> 1-File SQLite 1-Tabel)
# - Cukup 1 file LabTelemetryLogger_v3.1.exe di flashdisk -> klik 2x langsung di tiap PC lab!
# - Output: 1 file SQLite (.db) harian di C:\LabLogger\output\<HOSTNAME>_<IP>_<TANGGAL>.db
#   berisi HANYA 1 TABEL UTAMA (`lab_logs`) + 4 SQL View (0 byte) + tombol 1-klik EXPORT_CSV.bat.

import argparse
import ctypes
import os
import shutil
import signal
import subprocess
import sys
import time
import traceback
import winreg
from pathlib import Path

import psutil

if not getattr(sys, "frozen", False):
    _SRC_ROOT = Path(__file__).resolve().parent.parent
    if str(_SRC_ROOT) not in sys.path:
        sys.path.insert(0, str(_SRC_ROOT))

from src import collector, config, storage

_running = True
_mutex_handle = None

APP_NAME = "LabTelemetryLogger"
APP_VERSION = "3.3"
EXE_FILENAME = f"{APP_NAME}_v{APP_VERSION}.exe"
MUTEX_NAME = "Local\\LabTelemetryLogger_MHC_v3"
RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200


def _log_error(context: str, err: BaseException | str):
    """Mencatat error ke file logger_error.log tanpa menampilkan popup crash PyInstaller."""
    try:
        err_file = config.BASE_DIR / "logger_error.log"
        err_file.parent.mkdir(parents=True, exist_ok=True)
        if err_file.exists() and err_file.stat().st_size > 262_144:
            err_file.write_text("", encoding="utf-8")
        ts = time.strftime("%Y-%m-%d %H:%M:%S")
        body = "".join(traceback.format_exception(type(err), err, err.__traceback__)) if isinstance(err, BaseException) else str(err)
        with open(err_file, "a", encoding="utf-8") as f:
            f.write(f"[{ts}] {context}\n{body}\n")
    except Exception:
        pass


def _signal_handler(sig, frame):
    global _running
    _running = False


def _show_popup(title: str, message: str, icon: int = 0x40):
    try:
        ctypes.windll.user32.MessageBoxW(0, message, title, icon | 0x40000)
    except Exception:
        pass


def _is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _resolve_install_dir() -> Path:
    candidates = [
        Path(r"C:\LabLogger"),
        Path(os.environ.get("LOCALAPPDATA") or str(Path.home())) / "LabLogger",
    ]
    for cand in candidates:
        try:
            cand.mkdir(parents=True, exist_ok=True)
            probe = cand / ".write_test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink(missing_ok=True)
            return cand
        except Exception:
            continue
    return config.BASE_DIR


def _stop_other_instances():
    my_pid = os.getpid()
    parent_pid = os.getppid()
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            pid = proc.info["pid"]
            name = (proc.info["name"] or "").lower()
            if pid in (my_pid, parent_pid):
                continue
            if name.startswith("labtelemetrylogger") and name.endswith(".exe"):
                proc.kill()
        except Exception:
            continue
    time.sleep(0.6)


def _register_autostart(target_exe: Path) -> tuple[bool, str]:
    cmd_val = f'"{target_exe}" --daemon'
    modes: list[str] = []

    if _is_admin():
        ps_script = (
            f"$exe = '{target_exe}'; "
            "$action = New-ScheduledTaskAction -Execute $exe -Argument '--daemon' -WorkingDirectory (Split-Path $exe); "
            "$trigger = New-ScheduledTaskTrigger -AtLogOn; "
            "$principal = New-ScheduledTaskPrincipal -GroupId 'BUILTIN\\Users' -RunLevel Limited; "
            "$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
            "-ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) "
            "-MultipleInstances IgnoreNew; "
            f"Register-ScheduledTask -TaskName '{APP_NAME}' -Action $action -Trigger $trigger "
            "-Principal $principal -Settings $settings -Force | Out-Null"
        )
        try:
            r = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
                capture_output=True,
                creationflags=CREATE_NO_WINDOW,
                timeout=15,
            )
            if r.returncode == 0:
                modes.append("Task Scheduler (Semua Akun)")
        except Exception:
            pass

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, cmd_val)
            modes.append("HKLM Run")
        except Exception:
            pass

    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, cmd_val)
        modes.append("HKCU Run")
    except Exception:
        pass

    return (len(modes) > 0), (" + ".join(modes) if modes else "Gagal")


def _write_helper_bats(install_dir: Path, target_exe: Path):
    try:
        (install_dir / "UNINSTALL.bat").write_text(
            f'@echo off\r\n"{target_exe}" --uninstall\r\n',
            encoding="utf-8",
        )
        (install_dir / "EXPORT_CSV.bat").write_text(
            f'@echo off\r\n"{target_exe}" --export-csv\r\n',
            encoding="utf-8",
        )
    except Exception:
        pass


def perform_uninstall(show_popup: bool = True):
    try:
        subprocess.run(["schtasks", "/delete", "/tn", APP_NAME, "/f"], capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=10)
    except Exception:
        pass
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            with winreg.OpenKey(hive, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, APP_NAME)
        except Exception:
            pass

    _stop_other_instances()
    for base in (config.BASE_DIR, Path(r"C:\LabLogger")):
        try:
            (base / "logger.lock").unlink(missing_ok=True)
        except Exception:
            pass

    if show_popup:
        _show_popup(
            f"{APP_NAME} v{APP_VERSION} — Uninstall Selesai",
            "Auto-start telah dihapus dan perekam dihentikan.\n\n"
            f"Folder data SQLite (.db) di:\n{config.OUTPUT_DIR}\n"
            "TIDAK DIHAPUS dan tetap aman.",
            0x40,
        )


def perform_export_csv(show_popup: bool = True, include_full_raw: bool = False) -> int:
    """Mengekspor seluruh berkas .db di folder output\\ menjadi CSV bersih tanpa kolom kosong."""
    db_files = sorted(config.OUTPUT_DIR.glob("*.db"))
    if not db_files:
        if show_popup:
            _show_popup(
                f"{APP_NAME} v{APP_VERSION} — Ekspor CSV",
                f"Tidak ada file .db ditemukan di:\n{config.OUTPUT_DIR}",
                0x30,
            )
        return 1

    all_exported: list[Path] = []
    for dbp in db_files:
        all_exported.extend(storage.export_db_to_csv(dbp, include_full_raw=include_full_raw))

    export_dir = config.OUTPUT_DIR / "csv_export"
    if show_popup:
        _show_popup(
            f"{APP_NAME} v{APP_VERSION} — Ekspor CSV Selesai!",
            f"Berhasil mengekspor {len(db_files)} file SQLite (.db) menjadi {len(all_exported)} file CSV bersih!\n\n"
            f"Lokasi CSV hasil ekspor:\n{export_dir}",
            0x40,
        )
    return 0


def self_install_and_launch(show_popup: bool = True, install_dir_override: Path | None = None) -> int:
    install_dir = install_dir_override or _resolve_install_dir()
    install_dir.mkdir(parents=True, exist_ok=True)
    output_dir = install_dir / "output"
    output_dir.mkdir(parents=True, exist_ok=True)
    target_exe = install_dir / EXE_FILENAME

    src_exe = Path(sys.executable).resolve()
    same_file = os.path.normcase(str(src_exe)) == os.path.normcase(str(target_exe.resolve()))

    _stop_other_instances()
    (install_dir / "logger.lock").unlink(missing_ok=True)

    for old_exe in install_dir.glob("LabTelemetryLogger*.exe"):
        if os.path.normcase(str(old_exe.resolve())) != os.path.normcase(str(target_exe.resolve())):
            try:
                old_exe.unlink()
            except Exception:
                pass

    if not same_file:
        copied = False
        last_err = ""
        for _ in range(5):
            try:
                shutil.copy2(src_exe, target_exe)
                copied = True
                break
            except Exception as e:
                last_err = str(e)
                time.sleep(0.5)
        if not copied:
            if show_popup:
                _show_popup(f"{APP_NAME} — Gagal Pasang", f"Gagal menyalin EXE ke {target_exe}.\nError: {last_err}", 0x10)
            return 1

    _write_helper_bats(install_dir, target_exe)
    reg_ok, reg_mode = _register_autostart(target_exe)

    try:
        proc = subprocess.Popen(
            [str(target_exe), "--daemon"],
            cwd=str(install_dir),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
        )
    except Exception as e:
        if show_popup:
            _show_popup(f"{APP_NAME} — Gagal Jalankan", f"EXE tersalin, tapi gagal menjalankan background.\nError: {e}", 0x10)
        return 1

    db_found = None
    crashed = False
    deadline = time.time() + 12.0
    while time.time() < deadline:
        if proc.poll() is not None:
            crashed = True
            break
        found = sorted(output_dir.glob("*.db"))
        if found and found[-1].stat().st_size > 0:
            db_found = found[-1]
            break
        time.sleep(0.4)

    if crashed:
        err_log = install_dir / "logger_error.log"
        detail = ""
        if err_log.exists():
            try:
                detail = "\n\nDetail terakhir:\n" + err_log.read_text(encoding="utf-8")[-400:]
            except Exception:
                pass
        if show_popup:
            _show_popup(
                f"{APP_NAME} v{APP_VERSION} — GAGAL MEREKAM",
                f"Proses latar belakang berhenti tak terduga (kode keluar: {proc.returncode}).\n"
                f"Cek log di: {err_log}{detail}",
                0x10,
            )
        return 1

    status_db = f"AKTIF MEREKAM ({db_found.name})" if db_found else "Berjalan di latar belakang (sedang membuat file .db)"
    status_reg = reg_mode if reg_ok else "PERINGATAN: Auto-start gagal didaftarkan"

    if show_popup:
        _show_popup(
            f"{APP_NAME} v{APP_VERSION} — BERHASIL TERPASANG!",
            "Perekam 1-File SQLite (1 Tabel `lab_logs`, 1 Detik: Performa+GPU + Proses/Services + Jaringan/Domain) AKTIF!\n\n"
            f"• Status Rekam : {status_db}\n"
            f"• Auto-Start   : {status_reg}\n"
            f"• Folder Data  : {output_dir}\n"
            f"• Ekspor CSV   : Klik 2x {install_dir}\\EXPORT_CSV.bat\n"
            f"• Cara Cabut   : Klik 2x {install_dir}\\UNINSTALL.bat\n\n"
            "FLASHDISK BOLEH LANGSUNG DICABUT SEKARANG!",
            0x40,
        )
    return 0


def acquire_lock() -> bool:
    global _mutex_handle
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        kernel32.CreateMutexW.restype = ctypes.c_void_p
        _mutex_handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
        if ctypes.get_last_error() == 183:
            return False
    except Exception:
        pass

    if config.LOCK_FILE.exists():
        try:
            with open(config.LOCK_FILE, "r", encoding="utf-8") as f:
                old_pid = int(f.read().strip())
            if old_pid != os.getpid() and psutil.pid_exists(old_pid):
                proc_name = psutil.Process(old_pid).name().lower()
                if proc_name.startswith("python") or "labtelemetrylogger" in proc_name:
                    return False
        except Exception:
            pass

    try:
        config.BASE_DIR.mkdir(parents=True, exist_ok=True)
        with open(config.LOCK_FILE, "w", encoding="utf-8") as f:
            f.write(str(os.getpid()))
        return True
    except Exception:
        return False


def release_lock():
    global _mutex_handle
    try:
        if config.LOCK_FILE.exists():
            with open(config.LOCK_FILE, "r", encoding="utf-8") as f:
                pid_str = f.read().strip()
            if pid_str == str(os.getpid()) or not pid_str:
                config.LOCK_FILE.unlink()
    except Exception:
        pass
    if _mutex_handle:
        try:
            ctypes.WinDLL("kernel32").CloseHandle(ctypes.c_void_p(_mutex_handle))
        except Exception:
            pass
        _mutex_handle = None


def _emit(msg: str, verbose: bool, report_lines: list[str] | None):
    if report_lines is not None:
        report_lines.append(msg)
    if verbose:
        try:
            print(msg, flush=True)
        except Exception:
            pass


def run_loop(
    duration_seconds: float | None = None,
    verbose: bool = False,
    report_path: Path | None = None,
):
    global _running
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    report_lines: list[str] | None = [] if report_path else None

    if not acquire_lock():
        _emit("[INFO] Perekam telemetri sudah berjalan pada proses lain. Program keluar.", verbose, report_lines)
        if report_path and report_lines is not None:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text("\n".join(report_lines) + "\n", encoding="utf-8")
        sys.exit(0)

    wait_ip = 0.0 if duration_seconds else 4.0
    pc_slug = collector.warm_up(wait_for_ip_seconds=wait_ip)
    time.sleep(0.5)

    active_cols = collector.get_active_columns()
    writer = storage.UnifiedDailySQLiteWriter(active_columns=active_cols)

    start_time = time.time()
    next_tick = start_time
    last_profile_date = ""
    next_proc_full_at = 0.0
    next_svc_stopped_at = 0.0
    next_net_active_at = 0.0

    total_rows = 0
    tick_count = 0

    _emit("=" * 78, verbose, report_lines)
    _emit(f" LAB TELEMETRY LOGGER v{APP_VERSION} (SQLITE 1 TABEL, 1 DETIK PENUH) - {pc_slug}", verbose, report_lines)
    _emit(f" Output DB  : {config.OUTPUT_DIR / (pc_slug + '_' + time.strftime('%Y-%m-%d') + '.db')}", verbose, report_lines)
    _emit(f" GPU Auto   : {len(collector.hw_monitor.gpu_names)} terdeteksi ({'; '.join(collector.hw_monitor.gpu_names)})", verbose, report_lines)
    _emit("=" * 78, verbose, report_lines)

    try:
        while _running:
            now = time.time()
            if duration_seconds and (now - start_time) >= duration_seconds:
                break

            try:
                today_date = time.strftime("%Y-%m-%d")
                batch: list[dict] = []

                if today_date != last_profile_date:
                    prof_row = collector.collect_system_profile_row()
                    collector._cached_profile_fields = {
                        k: v for k, v in prof_row.items()
                        if k not in ("record_id", "timestamp", "record_type", "category", "event_type")
                    }
                    last_profile_date = today_date

                need_full_proc = now >= next_proc_full_at
                need_full_stopped_svc = now >= next_svc_stopped_at
                need_net_active = now >= next_net_active_at

                tel_row, tick_rows = collector.collect_tick_rows(
                    full_proc_snapshot=need_full_proc,
                    full_stopped_svc_snapshot=need_full_stopped_svc,
                    include_active_net_snapshot=need_net_active,
                )
                if tick_count == 0:
                    # Baris pertama: system_profile yang juga sudah membawa snapshot telemetri detik ke-1 (ZERO NULL!)
                    first_prof = dict(tel_row)
                    first_prof["record_type"] = "system_profile"
                    first_prof["category"] = "hardware_profile"
                    first_prof["event_type"] = "daily_profile"
                    batch.append(first_prof)
                batch.extend(tick_rows)

                written = writer.write_batch(batch)
                total_rows += written
                tick_count += 1

                if need_full_proc:
                    next_proc_full_at = now + config.PROCESS_FULL_SNAPSHOT_INTERVAL
                if need_full_stopped_svc:
                    next_svc_stopped_at = now + config.SERVICE_STOPPED_SNAPSHOT_INTERVAL
                if need_net_active:
                    next_net_active_at = now + config.NETWORK_ACTIVE_SNAPSHOT_INTERVAL

                if verbose or report_lines is not None:
                    gw = tel_row["gateway_ping_ms"] if tel_row["gateway_ping_ok"] else "N/A"
                    gpu = tel_row["gpu_percent"] if tel_row["gpu_percent"] != "" else "N/A"
                    gpu2 = tel_row["gpu_secondary_percent"] if tel_row["gpu_secondary_percent"] != "" else "-"
                    _emit(
                        f"[{tel_row['timestamp']}] CPU:{tel_row['cpu_percent']:5.1f}% | "
                        f"RAM:{tel_row['memory_percent']:5.1f}% | GPU:{gpu}%/{gpu2}% | "
                        f"GW:{gw}ms | +{written} rows | App:{tel_row['foreground_app']}",
                        verbose,
                        report_lines,
                    )
            except Exception as tick_err:
                _log_error("Error pada tick 1 detik (dilanjutkan ke detik berikutnya)", tick_err)
                _emit(f"[WARN] Tick error (diabaikan agar rekaman lanjut): {tick_err}", verbose, report_lines)

            next_tick += config.INTERVAL_SECONDS
            now_after = time.time()
            if now_after - next_tick > config.INTERVAL_SECONDS:
                next_tick = now_after
            time.sleep(max(0.0, next_tick - now_after))

    finally:
        collector.shutdown_monitors()
        fp = writer.current_filepath
        writer.close()
        release_lock()
        _emit("", verbose, report_lines)
        _emit(f"[SELESAI] {tick_count} detik | Total {total_rows} baris di 1 tabel SQLite `lab_logs`:", verbose, report_lines)
        if fp and fp.exists():
            _emit(f"  - {fp} ({fp.stat().st_size:,} bytes)", verbose, report_lines)
        if report_path and report_lines is not None:
            try:
                report_path.parent.mkdir(parents=True, exist_ok=True)
                report_path.write_text("\n".join(report_lines) + "\n", encoding="utf-8")
            except Exception:
                pass


def main():
    parser = argparse.ArgumentParser(description=f"Perekam Telemetri Lab v{APP_VERSION} (1-File SQLite 1-Tabel)")
    parser.add_argument("--daemon", action="store_true", help="Jalankan langsung senyap di latar belakang")
    parser.add_argument("--uninstall", action="store_true", help="Hapus auto-start & hentikan proses (output aman)")
    parser.add_argument("--export-csv", action="store_true", help="Ekspor seluruh file .db di output\\ ke CSV bersih")
    parser.add_argument("--export-full", action="store_true", help="Sertakan juga CSV mentah penuh 114 kolom saat ekspor")
    parser.add_argument("--no-popup", action="store_true", help="Tanpa dialog popup (untuk testing)")
    parser.add_argument("--install-dir", type=str, default=None, help="Override folder instalasi (untuk testing)")
    parser.add_argument("--test", action="store_true", help="Mode uji coba dengan ringkasan terminal")
    parser.add_argument("--duration", type=int, default=None, help="Durasi uji coba (detik)")
    parser.add_argument("--report", type=str, default=None, help="Simpan laporan uji coba ke teks")
    args = parser.parse_args()

    if args.uninstall:
        perform_uninstall(show_popup=not args.no_popup)
        sys.exit(0)

    if args.export_csv:
        code = perform_export_csv(show_popup=not args.no_popup, include_full_raw=args.export_full)
        sys.exit(code)

    if args.daemon or args.test or args.duration is not None or not getattr(sys, "frozen", False):
        rp = Path(args.report) if args.report else None
        run_loop(duration_seconds=args.duration, verbose=args.test, report_path=rp)
        sys.exit(0)

    override = Path(args.install_dir) if args.install_dir else None
    code = self_install_and_launch(show_popup=not args.no_popup, install_dir_override=override)
    sys.exit(code)


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception as fatal_err:
        _log_error("Fatal error di main()", fatal_err)
        sys.exit(1)
