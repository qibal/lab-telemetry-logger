# Konfigurasi Perekam Telemetri Laboratorium Komputer v3.0
# - 1 File EXE self-installing (tanpa ZIP, tanpa Python, tanpa .bat manual)
# - 1 File CSV tunggal per PC per hari: output\<HOSTNAME>_<IP>_<YYYY-MM-DD>.csv
# - Semua entitas dibedakan dengan kolom Primary Key & Pemisah:
#   record_id, timestamp, computer_id, mac_address, ip_address, record_type, category, event_type
# - Auto-detect hardware: semua GPU (iGPU + dGPU via NVML & PDH) & sensor suhu ACPI
# - Gabungan proses + Windows Services (lengkap resource CPU/RAM/Disk IO & kolom category)
# - Rekam interaksi jaringan per detik (local/remote IP, port, protocol, PID, proses, & domain DNS)

import os
import re
import socket
import sys
from pathlib import Path

if getattr(sys, "frozen", False):
    BASE_DIR = Path(sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parent.parent

OUTPUT_DIR = BASE_DIR / "output"
LOGS_DIR = OUTPUT_DIR
LOCK_FILE = BASE_DIR / "logger.lock"

# Interval loop utama (1 detik penuh)
INTERVAL_SECONDS = 1.0

# Threshold pencatatan 1-detik untuk proses/service aktif (started/exited/state_change/visible SELALU dicatat tiap 1 dtk!)
PROCESS_ACTIVE_CPU_THRESHOLD = 1.0
PROCESS_ACTIVE_MEM_MB_THRESHOLD = 100.0
PROCESS_ACTIVE_IO_KBPS_THRESHOLD = 10.0
SERVICE_ACTIVE_MEM_MB_THRESHOLD = 50.0

# Interval snapshot penuh arsip (agar tidak ada proses idle/service stopped yang terlewat, tanpa membengkak)
PROCESS_FULL_SNAPSHOT_INTERVAL = 60.0
SERVICE_STOPPED_SNAPSHOT_INTERVAL = 300.0
NETWORK_ACTIVE_SNAPSHOT_INTERVAL = 10.0

# Interval ping background non-blocking (native IcmpSendEcho)
GATEWAY_PING_INTERVAL = 1.0
INTERNET_PING_INTERVAL = 3.0
INTERNET_PING_TARGET = "1.1.1.1"
ICMP_TIMEOUT_MS = 500

COMPUTER_ID = os.environ.get("COMPUTERNAME", socket.gethostname()).upper()
PC_SLUG = COMPUTER_ID


def set_pc_slug(ip_address: str) -> str:
    """Membentuk identitas gabungan <COMPUTERNAME>_<IP-DASH> untuk nama 1 file CSV harian."""
    global PC_SLUG
    safe_host = re.sub(r"[^A-Za-z0-9_-]+", "-", COMPUTER_ID).strip("-") or "PC"
    if ip_address and not ip_address.startswith("127.") and ip_address != "0.0.0.0":
        safe_ip = re.sub(r"[^0-9A-Za-z_-]+", "-", ip_address).strip("-")
    else:
        safe_ip = "NO-IP"
    PC_SLUG = f"{safe_host}_{safe_ip}"
    return PC_SLUG


# SKEMA TUNGGAL 1 CSV HARIAN (Unified Single-Table Event Log — 100% 1 Kolom = 1 Nilai Atomik)
# Cara memecah di Pandas/Excel kapan saja:
#   df[df["record_type"] == "system_profile"]   -> Identitas hardware, umur PC, & jaringan
#   df[df["record_type"] == "telemetry"]        -> Metrik performa + GPU + jaringan + ping tiap 1 detik
#   df[df["record_type"] == "process_service"]  -> Aplikasi, proses latar belakang, & Windows Services + resource
#   df[df["record_type"] == "network_flow"]     -> Koneksi keluar/masuk (IP, port, proses) & akses domain website
UNIFIED_COLUMNS = [
    # --- A. Kunci Utama, Identitas PC, & Pemisah Tabel (PK / FK / Discriminator) [8] ---
    "record_id",
    "timestamp",
    "computer_id",
    "mac_address",
    "ip_address",
    "record_type",
    "category",
    "event_type",
    # --- B. Profil Hardware, Proksi Umur PC, GPU Terdeteksi, & Jaringan Statis (system_profile) [21] ---
    "username",
    "os_name",
    "os_version",
    "os_release",
    "os_architecture",
    "os_install_date",
    "bios_release_date",
    "motherboard_manufacturer",
    "motherboard_product",
    "cpu_name",
    "cpu_physical_cores",
    "cpu_logical_threads",
    "ram_total_gb",
    "gpu_count",
    "gpu_names",
    "has_gpu_monitor",
    "has_temp_monitor",
    "disk_c_total_gb",
    "disk_d_total_gb",
    "subnet_mask",
    "default_gateway",
    "dns_primary",
    "dns_secondary",
    "dhcp_enabled",
    # --- C. Telemetri Performa, GPU, Disk, Jaringan Global, & Ping 1 Detik (telemetry) [43] ---
    "net_interface_name",
    "net_is_up",
    "net_link_speed_mbps",
    "net_down_kbps",
    "net_up_kbps",
    "net_packets_recv_per_sec",
    "net_packets_sent_per_sec",
    "net_err_in",
    "net_err_out",
    "net_drop_in",
    "net_drop_out",
    "tcp_connections_count",
    "tcp_established_count",
    "gateway_ping_ok",
    "gateway_ping_ms",
    "internet_ping_ok",
    "internet_ping_ms",
    "cpu_percent",
    "cpu_user_percent",
    "cpu_system_percent",
    "cpu_freq_mhz",
    "memory_percent",
    "memory_used_gb",
    "memory_available_gb",
    "swap_percent",
    "swap_used_gb",
    "uptime_seconds",
    "gpu_percent",
    "gpu_secondary_percent",
    "gpu_mem_used_mb",
    "gpu_mem_total_mb",
    "gpu_temperature_c",
    "cpu_temperature_c",
    "disk_c_used_percent",
    "disk_c_free_gb",
    "disk_d_free_gb",
    "disk_io_read_kbps",
    "disk_io_write_kbps",
    "disk_io_read_iops",
    "disk_io_write_iops",
    "process_count",
    "thread_count",
    "handle_count_total",
    "running_services_count",
    "stopped_services_count",
    "service_changes_in_sec",
    "foreground_app",
    "foreground_pid",
    "foreground_title",
    "open_window_count",
    "visible_app_process_count",
    "top_cpu_process_name",
    "top_cpu_process_pid",
    "top_cpu_process_percent",
    "top_mem_process_name",
    "top_mem_process_pid",
    "top_mem_process_mb",
    # --- D. Gabungan Proses, Aplikasi, & Windows Services per 1 Detik (process_service) [16] ---
    "pid",
    "parent_pid",
    "process_name",
    "service_name",
    "service_display_name",
    "service_status",
    "service_start_type",
    "is_shared_svchost",
    "has_visible_window",
    "is_foreground",
    "proc_cpu_percent",
    "proc_memory_mb",
    "proc_disk_read_kbps",
    "proc_disk_write_kbps",
    "proc_thread_count",
    "proc_handle_count",
    # --- E. Interaksi Jaringan Keluar/Masuk & Domain Website (network_flow) [8] ---
    "protocol",
    "direction",
    "local_ip",
    "local_port",
    "remote_ip",
    "remote_port",
    "remote_domain",
    "conn_status",
    # --- F. Label Target Evaluasi [1] ---
    "is_disrupted",
]

CSV_COLUMNS = UNIFIED_COLUMNS
