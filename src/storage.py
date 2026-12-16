# Modul penyimpanan 1 berkas SQLite tunggal harian per PC v3.2 (Denormalized One-Big-Table, ZERO NULL!)
# - HANYA 1 TABEL DATA UTAMA: `lab_logs`
# - SEMUA baris (telemetry, process_service, network_flow) membawa data profil PC & telemetri 1 detik secara utuh
#   (sehingga saat dibuka di DBeaver -> Tables -> lab_logs, TIDAK ADA lautan [NULL]!)
# - Skema kolom hardware DINAMIS sesuai hasil auto-detect PC saat startup:
#   sensor/hardware yang tidak ada di PC tsb tidak dibuat kolom kosongnya.
# - Tetap menyediakan 4 SQL Views (v_telemetry, v_process_service, v_network_flow, v_system_profile)
#   dan fungsi ekspor CSV 1-klik (`EXPORT_CSV.bat`).

import csv
import sqlite3
import time
from pathlib import Path
from src import config


def sanitize_csv_text(value: str, max_len: int = 120) -> str:
    if not value:
        return ""
    return (
        str(value)
        .replace("\r", " ")
        .replace("\n", " ")
        .replace(",", " ")
        .strip()[:max_len]
    )


_INT_COLS = {
    "record_id", "cpu_physical_cores", "cpu_logical_threads", "gpu_count",
    "has_gpu_monitor", "has_temp_monitor", "dhcp_enabled",
    "net_is_up", "net_link_speed_mbps", "net_err_in", "net_err_out",
    "net_drop_in", "net_drop_out", "tcp_connections_count", "tcp_established_count",
    "gateway_ping_ok", "internet_ping_ok", "uptime_seconds",
    "process_count", "thread_count", "handle_count_total",
    "running_services_count", "stopped_services_count", "service_changes_in_sec",
    "foreground_pid", "open_window_count", "visible_app_process_count",
    "top_cpu_process_pid", "top_mem_process_pid",
    "pid", "parent_pid", "is_shared_svchost", "has_visible_window", "is_foreground",
    "proc_thread_count", "proc_handle_count", "local_port", "remote_port", "is_disrupted",
}

_REAL_COLS = {
    "ram_total_gb", "disk_c_total_gb", "disk_d_total_gb",
    "net_down_kbps", "net_up_kbps", "net_packets_recv_per_sec", "net_packets_sent_per_sec",
    "gateway_ping_ms", "internet_ping_ms",
    "cpu_percent", "cpu_user_percent", "cpu_system_percent", "cpu_freq_mhz",
    "memory_percent", "memory_used_gb", "memory_available_gb", "swap_percent", "swap_used_gb",
    "gpu_percent", "gpu_secondary_percent", "gpu_mem_used_mb", "gpu_mem_total_mb",
    "gpu_temperature_c", "cpu_temperature_c",
    "disk_c_used_percent", "disk_c_free_gb", "disk_d_free_gb",
    "disk_io_read_kbps", "disk_io_write_kbps", "disk_io_read_iops", "disk_io_write_iops",
    "top_cpu_process_percent", "top_mem_process_mb",
    "proc_cpu_percent", "proc_memory_mb", "proc_disk_read_kbps", "proc_disk_write_kbps",
}

_VIEW_SPECS = {
    "v_system_profile": (
        "system_profile",
        [
            "record_id", "timestamp", "computer_id", "mac_address", "ip_address",
            "username", "os_name", "os_version", "os_release", "os_architecture",
            "os_install_date", "bios_release_date", "motherboard_manufacturer", "motherboard_product",
            "cpu_name", "cpu_physical_cores", "cpu_logical_threads", "ram_total_gb",
            "gpu_count", "gpu_names", "has_gpu_monitor", "has_temp_monitor",
            "disk_c_total_gb", "disk_d_total_gb", "net_interface_name",
            "subnet_mask", "default_gateway", "dns_primary", "dns_secondary", "dhcp_enabled",
        ],
    ),
    "v_telemetry": (
        "telemetry",
        [
            "record_id", "timestamp", "computer_id", "mac_address", "ip_address", "username",
            "net_interface_name", "net_is_up", "net_link_speed_mbps",
            "net_down_kbps", "net_up_kbps", "net_packets_recv_per_sec", "net_packets_sent_per_sec",
            "net_err_in", "net_err_out", "net_drop_in", "net_drop_out",
            "tcp_connections_count", "tcp_established_count",
            "gateway_ping_ok", "gateway_ping_ms", "internet_ping_ok", "internet_ping_ms",
            "cpu_percent", "cpu_user_percent", "cpu_system_percent", "cpu_freq_mhz",
            "memory_percent", "memory_used_gb", "memory_available_gb", "swap_percent", "swap_used_gb",
            "uptime_seconds",
            "gpu_percent", "gpu_secondary_percent", "gpu_mem_used_mb", "gpu_mem_total_mb",
            "gpu_temperature_c", "cpu_temperature_c",
            "disk_c_used_percent", "disk_c_free_gb", "disk_d_free_gb",
            "disk_io_read_kbps", "disk_io_write_kbps", "disk_io_read_iops", "disk_io_write_iops",
            "process_count", "thread_count", "handle_count_total",
            "running_services_count", "stopped_services_count", "service_changes_in_sec",
            "foreground_app", "foreground_pid", "foreground_title",
            "open_window_count", "visible_app_process_count",
            "top_cpu_process_name", "top_cpu_process_pid", "top_cpu_process_percent",
            "top_mem_process_name", "top_mem_process_pid", "top_mem_process_mb",
            "is_disrupted",
        ],
    ),
    "v_process_service": (
        "process_service",
        [
            "record_id", "timestamp", "computer_id", "mac_address", "ip_address", "username",
            "category", "event_type", "pid", "parent_pid", "process_name",
            "service_name", "service_display_name", "service_status", "service_start_type",
            "is_shared_svchost", "has_visible_window", "is_foreground",
            "proc_cpu_percent", "proc_memory_mb", "proc_disk_read_kbps", "proc_disk_write_kbps",
            "proc_thread_count", "proc_handle_count",
            "cpu_percent", "memory_percent", "gpu_percent", "disk_c_free_gb", "foreground_app",
            "is_disrupted",
        ],
    ),
    "v_network_flow": (
        "network_flow",
        [
            "record_id", "timestamp", "computer_id", "mac_address", "ip_address", "username",
            "category", "event_type", "pid", "process_name",
            "proc_cpu_percent", "proc_memory_mb",
            "protocol", "direction", "local_ip", "local_port",
            "remote_ip", "remote_port", "remote_domain", "conn_status",
            "net_down_kbps", "net_up_kbps", "gateway_ping_ms", "internet_ping_ms",
            "is_disrupted",
        ],
    ),
}


def _col_sql_def(col: str) -> str:
    if col == "record_id":
        return "record_id INTEGER PRIMARY KEY AUTOINCREMENT"
    if col in _INT_COLS:
        return f"{col} INTEGER NOT NULL DEFAULT 0"
    if col in _REAL_COLS:
        return f"{col} REAL NOT NULL DEFAULT 0.0"
    return f"{col} TEXT NOT NULL DEFAULT '-'"


def _default_for_col(col: str):
    if col in _INT_COLS:
        return 0
    if col in _REAL_COLS:
        return 0.0
    return "-"


class UnifiedDailySQLiteWriter:
    """Menyimpan seluruh log 1 detik ke 1 file SQLite (.db) harian dengan HANYA 1 TABEL UTAMA (`lab_logs`),
    skema hardware adaptif (kolom sensor tak tersedia tidak dibuat), dan ZERO NULL!
    """

    def __init__(self, active_columns: list[str] | None = None):
        self.all_columns = list(active_columns or config.UNIFIED_COLUMNS)
        self.insert_cols = [c for c in self.all_columns if c != "record_id"]
        self.insert_sql = (
            f"INSERT INTO lab_logs ({', '.join(self.insert_cols)}) "
            f"VALUES ({', '.join('?' for _ in self.insert_cols)})"
        )
        self.current_date: str | None = None
        self.current_slug: str | None = None
        self.current_filepath: Path | None = None
        self.conn: sqlite3.Connection | None = None
        self.last_telemetry_ts: str | None = None

        config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    def _get_daily_filepath(self, date_str: str) -> Path:
        config.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        return config.OUTPUT_DIR / f"{config.PC_SLUG}_{date_str}.db"

    def _init_schema(self, conn: sqlite3.Connection):
        conn.execute("PRAGMA journal_mode=DELETE;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA temp_store=MEMORY;")

        col_defs = ",\n    ".join(_col_sql_def(c) for c in self.all_columns)
        conn.execute(f"CREATE TABLE IF NOT EXISTS lab_logs (\n    {col_defs}\n);")

        # Jika membuka file .db yang sudah ada dari hari yang sama, sesuaikan daftar kolom aktual tabel
        existing_cols = [r[1] for r in conn.execute("PRAGMA table_info(lab_logs)").fetchall()]
        for col in self.all_columns:
            if col not in existing_cols and col != "record_id":
                conn.execute(f"ALTER TABLE lab_logs ADD COLUMN {_col_sql_def(col)};")
                existing_cols.append(col)

        self.all_columns = existing_cols
        self.insert_cols = [c for c in self.all_columns if c != "record_id"]
        self.insert_sql = (
            f"INSERT INTO lab_logs ({', '.join(self.insert_cols)}) "
            f"VALUES ({', '.join('?' for _ in self.insert_cols)})"
        )

        conn.execute("CREATE INDEX IF NOT EXISTS idx_lab_logs_type_ts ON lab_logs (record_type, timestamp);")

        col_set = set(self.all_columns)
        for view_name, (rt_val, cols) in _VIEW_SPECS.items():
            valid_cols = [c for c in cols if c in col_set]
            conn.execute(f"DROP VIEW IF EXISTS {view_name};")
            conn.execute(
                f"CREATE VIEW {view_name} AS "
                f"SELECT {', '.join(valid_cols)} FROM lab_logs WHERE record_type = '{rt_val}';"
            )
        conn.commit()

    def _rotate_file_if_needed(self, date_str: str):
        slug = config.PC_SLUG
        if date_str != self.current_date or slug != self.current_slug or self.conn is None:
            self.close()
            self.current_date = date_str
            self.current_slug = slug
            self.current_filepath = self._get_daily_filepath(date_str)
            self.conn = sqlite3.connect(str(self.current_filepath), timeout=15.0)
            self._init_schema(self.conn)

            try:
                cur = self.conn.execute(
                    "SELECT timestamp FROM lab_logs WHERE record_type = 'telemetry' ORDER BY record_id DESC LIMIT 1"
                )
                row = cur.fetchone()
                self.last_telemetry_ts = row[0] if row else None
            except Exception:
                self.last_telemetry_ts = None

    def _fill_val(self, col: str, val):
        if val is None or val == "":
            return _default_for_col(col)
        return val

    def write_batch(self, rows: list[dict]) -> int:
        if not rows:
            return 0
        ts = rows[0].get("timestamp", "")
        date_str = ts.split(" ")[0] if " " in ts else time.strftime("%Y-%m-%d")
        self._rotate_file_if_needed(date_str)

        tuples = []
        for row in rows:
            if row.get("record_type") == "telemetry":
                if ts and ts == self.last_telemetry_ts:
                    continue
                self.last_telemetry_ts = ts
            tuples.append(tuple(self._fill_val(c, row.get(c)) for c in self.insert_cols))

        if not tuples:
            return 0

        try:
            with self.conn:
                self.conn.executemany(self.insert_sql, tuples)
            return len(tuples)
        except Exception:
            return 0

    def close(self):
        if self.conn is not None:
            try:
                self.conn.commit()
                self.conn.close()
            except Exception:
                pass
            self.conn = None


def export_db_to_csv(db_path: Path, export_dir: Path | None = None, include_full_raw: bool = False) -> list[Path]:
    """Mengekspor 1 berkas SQLite (.db) ke CSV bersih per view + opsional 1 CSV penuh."""
    out_dir = export_dir or (db_path.parent / "csv_export")
    out_dir.mkdir(parents=True, exist_ok=True)
    exported: list[Path] = []
    stem = db_path.stem

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        table_cols = [r[1] for r in conn.execute("PRAGMA table_info(lab_logs)").fetchall()]
        table_col_set = set(table_cols)

        targets = []
        for vname, (_rt, cols) in _VIEW_SPECS.items():
            valid_cols = [c for c in cols if c in table_col_set]
            targets.append((vname, valid_cols))
        if include_full_raw:
            targets.append(("lab_logs", table_cols))

        for source_name, cols in targets:
            cur = conn.execute(f"SELECT {', '.join(cols)} FROM {source_name}")
            suffix = source_name[2:] if source_name.startswith("v_") else source_name
            csv_path = out_dir / f"{stem}_{suffix}.csv"
            with open(csv_path, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(cols)
                while True:
                    chunk = cur.fetchmany(2000)
                    if not chunk:
                        break
                    w.writerows(chunk)
            exported.append(csv_path)
    finally:
        conn.close()

    return exported
