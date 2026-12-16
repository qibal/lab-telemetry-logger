# Modul pengumpul telemetri terpadu v3.0 (1 File CSV Tunggal, 1 Detik Penuh, Native Win32)
# 1. Hardware Auto-Detect: semua GPU (iGPU + dGPU via Registry, NVML, & Windows PDH) + Sensor Suhu ACPI
# 2. Ping Sub-ms non-blocking: IcmpSendEcho + perf_counter (tidak lagi membulatkan <1ms jadi 0.0)
# 3. Gabungan Proses + Aplikasi + Windows Services (lengkap CPU, RAM, Disk R/W KB/s, Thread, Handle, & category)
# 4. Interaksi Jaringan 1 Detik: koneksi TCP/UDP keluar-masuk (IP, port, PID, proses) + Domain Website via DNS Cache

import ctypes
from ctypes import wintypes
import getpass
import os
import platform
import socket
import struct
import threading
import time
import winreg

import psutil

from src import config
from src.storage import sanitize_csv_text

# --- State baseline perhitungan delta 1 detik ---
_prev_disk_io = None
_prev_disk_ts = 0.0
_prev_net_io = None
_prev_net_ts = 0.0
_prev_proc_times: dict[int, int] = {}
_prev_proc_io: dict[int, tuple[int, int]] = {}       # pid -> (read_bytes, write_bytes)
_prev_proc_info: dict[int, tuple[str, int]] = {}     # pid -> (name, parent_pid)
_prev_proc_ts = 0.0
_proc_name_by_pid: dict[int, str] = {}
_prev_service_statuses: dict[str, str] = {}
_service_start_type_cache: dict[str, str] = {}
_prev_connections: dict[tuple, dict] = {}
_cached_gateway_ip: str = ""
_cached_gateway_ts: float = 0.0
_cached_profile_fields: dict = {}
_last_proc_metrics_by_pid: dict[int, dict] = {}
_last_gpu_secondary: float = 0.0
_pdh_swap_disabled: bool = False

try:
    psutil.cpu_percent(interval=None)
    psutil.cpu_times_percent(interval=None)
except Exception:
    pass

# --- Win32 kernel32 Memory & Uptime Fallback (100% bebas PDH / Performance Counters!) ---
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)


class _MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [
        ("dwLength", wintypes.DWORD),
        ("dwMemoryLoad", wintypes.DWORD),
        ("ullTotalPhys", ctypes.c_ulonglong),
        ("ullAvailPhys", ctypes.c_ulonglong),
        ("ullTotalPageFile", ctypes.c_ulonglong),
        ("ullAvailPageFile", ctypes.c_ulonglong),
        ("ullTotalVirtual", ctypes.c_ulonglong),
        ("ullAvailVirtual", ctypes.c_ulonglong),
        ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
    ]


_kernel32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(_MEMORYSTATUSEX)]
_kernel32.GlobalMemoryStatusEx.restype = wintypes.BOOL
_kernel32.GetTickCount64.argtypes = []
_kernel32.GetTickCount64.restype = ctypes.c_ulonglong


def _win32_memory_fallback() -> dict:
    """Membaca RAM & Pagefile/Swap langsung dari Kernel Windows (GlobalMemoryStatusEx)
    tanpa PDH (PdhAddEnglishCounterW), sehingga 100% aman di PC lab yang Performance Counter-nya rusak/disabled.
    """
    ms = _MEMORYSTATUSEX()
    ms.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
    if not _kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
        return {
            "ram_total_gb": 0.0,
            "mem_pct": 0.0,
            "mem_used_gb": 0.0,
            "mem_avail_gb": 0.0,
            "swap_pct": 0.0,
            "swap_used_gb": 0.0,
        }
    total_phys = int(ms.ullTotalPhys)
    avail_phys = int(ms.ullAvailPhys)
    used_phys = max(0, total_phys - avail_phys)
    mem_pct = round((used_phys / total_phys) * 100.0, 1) if total_phys > 0 else float(ms.dwMemoryLoad)

    # Commit limit = RAM + Pagefile; Commit used = total_commit - avail_commit
    total_commit = int(ms.ullTotalPageFile)
    avail_commit = int(ms.ullAvailPageFile)
    used_commit = max(0, total_commit - avail_commit)
    pagefile_total = max(0, total_commit - total_phys)
    if pagefile_total > 0:
        pagefile_used = max(0, min(pagefile_total, used_commit - used_phys))
        swap_pct = round((pagefile_used / pagefile_total) * 100.0, 1)
        swap_used_gb = round(pagefile_used / (1024 ** 3), 2)
    elif total_commit > 0:
        swap_pct = round((used_commit / total_commit) * 100.0, 1)
        swap_used_gb = round(max(0, used_commit - used_phys) / (1024 ** 3), 2)
    else:
        swap_pct = 0.0
        swap_used_gb = 0.0

    return {
        "ram_total_gb": round(total_phys / (1024 ** 3), 2),
        "mem_pct": mem_pct,
        "mem_used_gb": round(used_phys / (1024 ** 3), 2),
        "mem_avail_gb": round(avail_phys / (1024 ** 3), 2),
        "swap_pct": swap_pct,
        "swap_used_gb": swap_used_gb,
    }

# --- Win32 user32 (foreground & visible desktop windows, aman 64-bit) ---
_user32 = ctypes.WinDLL("user32", use_last_error=True)
_user32.GetForegroundWindow.restype = wintypes.HWND
_user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
_user32.GetWindowTextLengthW.restype = ctypes.c_int
_user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
_user32.GetWindowTextW.restype = ctypes.c_int
_user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
_user32.GetWindowThreadProcessId.restype = wintypes.DWORD
_user32.IsWindowVisible.argtypes = [wintypes.HWND]
_user32.IsWindowVisible.restype = wintypes.BOOL
_WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
_user32.EnumWindows.argtypes = [_WNDENUMPROC, wintypes.LPARAM]
_user32.EnumWindows.restype = wintypes.BOOL

# --- Win32 ntdll (NtQuerySystemInformation dengan IO counters per proses, ~8ms) ---
_ntdll = ctypes.WinDLL("ntdll")


class _UNICODE_STRING(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_void_p),
    ]


class _SYSTEM_PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("NextEntryOffset", wintypes.ULONG),
        ("NumberOfThreads", wintypes.ULONG),
        ("WorkingSetPrivateSize", ctypes.c_int64),
        ("HardFaultCount", wintypes.ULONG),
        ("NumberOfThreadsHighWatermark", wintypes.ULONG),
        ("CycleTime", ctypes.c_uint64),
        ("CreateTime", ctypes.c_int64),
        ("UserTime", ctypes.c_int64),
        ("KernelTime", ctypes.c_int64),
        ("ImageName", _UNICODE_STRING),
        ("BasePriority", wintypes.LONG),
        ("UniqueProcessId", ctypes.c_void_p),
        ("InheritedFromUniqueProcessId", ctypes.c_void_p),
        ("HandleCount", wintypes.ULONG),
        ("SessionId", wintypes.ULONG),
        ("UniqueProcessKey", ctypes.c_size_t),
        ("PeakVirtualSize", ctypes.c_size_t),
        ("VirtualSize", ctypes.c_size_t),
        ("PageFaultCount", wintypes.ULONG),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
        ("PrivatePageCount", ctypes.c_size_t),
        ("ReadOperationCount", ctypes.c_int64),
        ("WriteOperationCount", ctypes.c_int64),
        ("OtherOperationCount", ctypes.c_int64),
        ("ReadTransferCount", ctypes.c_int64),
        ("WriteTransferCount", ctypes.c_int64),
        ("OtherTransferCount", ctypes.c_int64),
    ]


# --- Win32 advapi32 (EnumServicesStatusExW ~5.6ms untuk semua Windows Services) ---
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_SC_MANAGER_ENUMERATE_SERVICE = 0x0004
_SERVICE_WIN32 = 0x00000030
_SERVICE_STATE_ALL = 0x00000003
_SC_ENUM_PROCESS_INFO = 0
_SERVICE_STATE_MAP = {
    1: "stopped",
    2: "start_pending",
    3: "stop_pending",
    4: "running",
    5: "continue_pending",
    6: "pause_pending",
    7: "paused",
}
_SERVICE_START_MAP = {0: "boot", 1: "system", 2: "automatic", 3: "manual", 4: "disabled"}


class _SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wintypes.DWORD),
        ("dwCurrentState", wintypes.DWORD),
        ("dwControlsAccepted", wintypes.DWORD),
        ("dwWin32ExitCode", wintypes.DWORD),
        ("dwServiceSpecificExitCode", wintypes.DWORD),
        ("dwCheckPoint", wintypes.DWORD),
        ("dwWaitHint", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwServiceFlags", wintypes.DWORD),
    ]


class _ENUM_SERVICE_STATUS_PROCESSW(ctypes.Structure):
    _fields_ = [
        ("lpServiceName", wintypes.LPWSTR),
        ("lpDisplayName", wintypes.LPWSTR),
        ("ServiceStatusProcess", _SERVICE_STATUS_PROCESS),
    ]


_advapi32.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
_advapi32.OpenSCManagerW.restype = wintypes.HANDLE
_advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
_advapi32.CloseServiceHandle.restype = wintypes.BOOL
_advapi32.EnumServicesStatusExW.argtypes = [
    wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
    wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
    ctypes.POINTER(wintypes.DWORD), wintypes.LPCWSTR,
]
_advapi32.EnumServicesStatusExW.restype = wintypes.BOOL

# --- Win32 iphlpapi (Native ICMP Echo non-blocking) ---
_iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
_iphlpapi.IcmpCreateFile.restype = wintypes.HANDLE
_iphlpapi.IcmpCloseHandle.argtypes = [wintypes.HANDLE]
_iphlpapi.IcmpCloseHandle.restype = wintypes.BOOL


class _ICMP_ECHO_REPLY(ctypes.Structure):
    _fields_ = [
        ("Address", wintypes.ULONG),
        ("Status", wintypes.ULONG),
        ("RoundTripTime", wintypes.ULONG),
        ("DataSize", wintypes.USHORT),
        ("Reserved", wintypes.USHORT),
        ("Data", ctypes.c_void_p),
        ("Options", ctypes.c_ubyte * 8),
    ]


_iphlpapi.IcmpSendEcho.argtypes = [
    wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.WORD,
    ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
]
_iphlpapi.IcmpSendEcho.restype = wintypes.DWORD


# --- Hardware Auto-Detect: GPU (NVML + PDH semua iGPU/dGPU) & Thermal ACPI ---
class _PDH_FMT_COUNTERVALUE(ctypes.Structure):
    _fields_ = [("CStatus", wintypes.DWORD), ("_pad", wintypes.DWORD), ("doubleValue", ctypes.c_double)]


class _PDH_FMT_COUNTERVALUE_ITEM_W(ctypes.Structure):
    _fields_ = [("szName", wintypes.LPWSTR), ("FmtValue", _PDH_FMT_COUNTERVALUE)]


class _NVML_UTIL(ctypes.Structure):
    _fields_ = [("gpu", ctypes.c_uint), ("memory", ctypes.c_uint)]


class _NVML_MEM(ctypes.Structure):
    _fields_ = [("total", ctypes.c_ulonglong), ("free", ctypes.c_ulonglong), ("used", ctypes.c_ulonglong)]


class HardwareAutoMonitor:
    """Mendeteksi otomatis hardware GPU (iGPU + dGPU) dan sensor suhu di awal start.
    Jika hardware/sensor tersedia -> direkam setiap detik. Jika tidak ada -> otomatis dilewati (0 beban).
    """

    def __init__(self):
        self.gpu_names: list[str] = []
        self.has_nvml: bool = False
        self.has_pdh_gpu: bool = False
        self.has_pdh_temp: bool = False

        self._nvml = None
        self._nvml_handle = None
        self._pdh = None
        self._pdh_gpu_query = None
        self._pdh_gpu_counter = None
        self._pdh_temp_query = None
        self._pdh_temp_counter = None

    def init_autodetect(self):
        self.gpu_names = _get_all_gpu_names()

        # 1. Coba NVML (NVIDIA dGPU langsung via nvml.dll — 0.3ms!)
        try:
            nvml = ctypes.WinDLL("nvml.dll")
            if nvml.nvmlInit_v2() == 0:
                cnt = wintypes.DWORD(0)
                if nvml.nvmlDeviceGetCount_v2(ctypes.byref(cnt)) == 0 and cnt.value > 0:
                    h = ctypes.c_void_p()
                    if nvml.nvmlDeviceGetHandleByIndex_v2(0, ctypes.byref(h)) == 0:
                        self._nvml = nvml
                        self._nvml_handle = h
                        self.has_nvml = True
        except Exception:
            self.has_nvml = False

        # 2. Coba Windows PDH GPU Engine (berjalan di Intel UHD, AMD Vega iGPU, AMD dGPU, & NVIDIA!)
        try:
            pdh = ctypes.WinDLL("pdh.dll")
            self._pdh = pdh
            q = ctypes.c_void_p()
            c = ctypes.c_void_p()
            if pdh.PdhOpenQueryW(None, 0, ctypes.byref(q)) == 0:
                if pdh.PdhAddEnglishCounterW(q, r"\GPU Engine(*)\Utilization Percentage", 0, ctypes.byref(c)) == 0:
                    pdh.PdhCollectQueryData(q)
                    self._pdh_gpu_query = q
                    self._pdh_gpu_counter = c
                    self.has_pdh_gpu = True
                else:
                    pdh.PdhCloseQuery(q)
        except Exception:
            self.has_pdh_gpu = False

        # 3. Coba Windows PDH Thermal Zone (suhu CPU ACPI — hanya aktif bila PC mendukung!)
        try:
            if self._pdh:
                qt = ctypes.c_void_p()
                ct = ctypes.c_void_p()
                if self._pdh.PdhOpenQueryW(None, 0, ctypes.byref(qt)) == 0:
                    if self._pdh.PdhAddEnglishCounterW(qt, r"\Thermal Zone Information(*)\Temperature", 0, ctypes.byref(ct)) == 0:
                        self._pdh.PdhCollectQueryData(qt)
                        buf_sz = wintypes.DWORD(0)
                        cnt = wintypes.DWORD(0)
                        self._pdh.PdhGetFormattedCounterArrayW(ct, 0x200, ctypes.byref(buf_sz), ctypes.byref(cnt), None)
                        if cnt.value > 0:
                            self._pdh_temp_query = qt
                            self._pdh_temp_counter = ct
                            self.has_pdh_temp = True
                        else:
                            self._pdh.PdhCloseQuery(qt)
                    else:
                        self._pdh.PdhCloseQuery(qt)
        except Exception:
            self.has_pdh_temp = False

    def sample(self) -> dict:
        out = {
            "gpu_percent": "",
            "gpu_secondary_percent": "",
            "gpu_mem_used_mb": "",
            "gpu_mem_total_mb": "",
            "gpu_temperature_c": "",
            "cpu_temperature_c": "",
        }

        nvml_util = None
        if self.has_nvml and self._nvml and self._nvml_handle:
            try:
                u = _NVML_UTIL()
                if self._nvml.nvmlDeviceGetUtilizationRates(self._nvml_handle, ctypes.byref(u)) == 0:
                    nvml_util = round(float(u.gpu), 1)
                    out["gpu_percent"] = nvml_util
                m = _NVML_MEM()
                if self._nvml.nvmlDeviceGetMemoryInfo(self._nvml_handle, ctypes.byref(m)) == 0:
                    out["gpu_mem_used_mb"] = round(m.used / (1024 ** 2), 1)
                    out["gpu_mem_total_mb"] = round(m.total / (1024 ** 2), 1)
                t = ctypes.c_uint(0)
                if self._nvml.nvmlDeviceGetTemperature(self._nvml_handle, 0, ctypes.byref(t)) == 0:
                    out["gpu_temperature_c"] = round(float(t.value), 1)
            except Exception:
                pass

        if self.has_pdh_gpu and self._pdh and self._pdh_gpu_query:
            try:
                self._pdh.PdhCollectQueryData(self._pdh_gpu_query)
                buf_sz = wintypes.DWORD(0)
                cnt = wintypes.DWORD(0)
                self._pdh.PdhGetFormattedCounterArrayW(self._pdh_gpu_counter, 0x200, ctypes.byref(buf_sz), ctypes.byref(cnt), None)
                if buf_sz.value > 0 and cnt.value > 0:
                    buf = ctypes.create_string_buffer(buf_sz.value)
                    if self._pdh.PdhGetFormattedCounterArrayW(self._pdh_gpu_counter, 0x200, ctypes.byref(buf_sz), ctypes.byref(cnt), buf) == 0:
                        arr = ctypes.cast(buf, ctypes.POINTER(_PDH_FMT_COUNTERVALUE_ITEM_W))
                        # Kelompokkan per LUID & engtype (ambil puncak per adapter agar tidak melebihi 100%)
                        by_luid_eng: dict[tuple[str, str], float] = {}
                        for i in range(cnt.value):
                            item = arr[i]
                            if item.FmtValue.CStatus != 0:
                                continue
                            nm = item.szName or ""
                            parts = nm.split("_")
                            luid = (parts[3] + "_" + parts[4]) if len(parts) > 4 else "gpu0"
                            eng = parts[-1] if parts else "3D"
                            key = (luid, eng)
                            by_luid_eng[key] = by_luid_eng.get(key, 0.0) + float(item.FmtValue.doubleValue)
                        by_luid_max: dict[str, float] = {}
                        for (luid, _eng), total_v in by_luid_eng.items():
                            clamped = min(100.0, total_v)
                            if clamped > by_luid_max.get(luid, 0.0):
                                by_luid_max[luid] = clamped
                        vals = sorted((round(v, 1) for v in by_luid_max.values()), reverse=True)
                        global _last_gpu_secondary
                        if nvml_util is None and vals:
                            out["gpu_percent"] = vals[0]
                            if len(vals) > 1:
                                out["gpu_secondary_percent"] = vals[1]
                                _last_gpu_secondary = vals[1]
                            else:
                                out["gpu_secondary_percent"] = _last_gpu_secondary
                        elif nvml_util is not None:
                            if len(vals) > 1:
                                out["gpu_secondary_percent"] = vals[1]
                                _last_gpu_secondary = vals[1]
                            else:
                                out["gpu_secondary_percent"] = _last_gpu_secondary
            except Exception:
                pass

        if self.has_pdh_temp and self._pdh and self._pdh_temp_query:
            try:
                self._pdh.PdhCollectQueryData(self._pdh_temp_query)
                buf_sz = wintypes.DWORD(0)
                cnt = wintypes.DWORD(0)
                self._pdh.PdhGetFormattedCounterArrayW(self._pdh_temp_counter, 0x200, ctypes.byref(buf_sz), ctypes.byref(cnt), None)
                if buf_sz.value > 0 and cnt.value > 0:
                    buf = ctypes.create_string_buffer(buf_sz.value)
                    if self._pdh.PdhGetFormattedCounterArrayW(self._pdh_temp_counter, 0x200, ctypes.byref(buf_sz), ctypes.byref(cnt), buf) == 0:
                        arr = ctypes.cast(buf, ctypes.POINTER(_PDH_FMT_COUNTERVALUE_ITEM_W))
                        temps_c = []
                        for i in range(cnt.value):
                            if arr[i].FmtValue.CStatus == 0:
                                k_val = float(arr[i].FmtValue.doubleValue)
                                c_val = k_val - 273.15 if k_val > 200.0 else k_val
                                if 5.0 <= c_val <= 125.0:
                                    temps_c.append(c_val)
                        if temps_c:
                            out["cpu_temperature_c"] = round(max(temps_c), 1)
            except Exception:
                pass

        return out

    def close(self):
        if self.has_nvml and self._nvml:
            try:
                self._nvml.nvmlShutdown()
            except Exception:
                pass
        if self._pdh:
            for q in (self._pdh_gpu_query, self._pdh_temp_query):
                if q:
                    try:
                        self._pdh.PdhCloseQuery(q)
                    except Exception:
                        pass


hw_monitor = HardwareAutoMonitor()


# --- Native Windows DNS Cache + Background IP-to-Domain Mapper ---
class _DNS_CACHE_ENTRY(ctypes.Structure):
    pass


_DNS_CACHE_ENTRY._fields_ = [
    ("pNext", ctypes.POINTER(_DNS_CACHE_ENTRY)),
    ("pszName", wintypes.LPWSTR),
    ("wType", wintypes.WORD),
    ("wDataLength", wintypes.WORD),
    ("dwFlags", wintypes.DWORD),
]


class _DNS_RECORD_A_HDR(ctypes.Structure):
    _fields_ = [
        ("pNext", ctypes.c_void_p),
        ("pName", wintypes.LPWSTR),
        ("wType", wintypes.WORD),
        ("wDataLength", wintypes.WORD),
        ("Flags", wintypes.DWORD),
        ("dwTtl", wintypes.DWORD),
        ("dwReserved", wintypes.DWORD),
        ("IpAddress", wintypes.DWORD),
    ]


class BackgroundDnsMonitor:
    """Membaca Windows DNS Client Cache tiap 1 detik via dnsapi.dll (~9ms) tanpa subprocess/CMD.
    Menyimpan peta IP -> Domain dan melaporkan setiap domain baru yang diakses pada detik persisnya.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._dnsapi = None
        self._seen_domains: set[str] = set()
        self._ip_to_domain: dict[str, str] = {}
        self._new_domain_events: list[tuple[str, str]] = []  # (domain, primary_ip)
        self._initialized = False
        try:
            self._dnsapi = ctypes.WinDLL("dnsapi.dll")
        except Exception:
            self._dnsapi = None

    def start(self):
        if not self._dnsapi or (self._thread and self._thread.is_alive()):
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="DnsCacheMonitor", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)

    def _resolve_cached_a(self, domain: str) -> list[str]:
        ips: list[str] = []
        if not self._dnsapi:
            return ips
        try:
            rec_ptr = ctypes.c_void_p()
            # 1 = DNS_TYPE_A, 0x100 = DNS_QUERY_NO_WIRE_QUERY (cache-only, 0 paket jaringan!)
            rc = self._dnsapi.DnsQuery_W(domain, 1, 0x100, None, ctypes.byref(rec_ptr), None)
            if rc == 0 and rec_ptr.value:
                ptr = rec_ptr.value
                while ptr:
                    rec = _DNS_RECORD_A_HDR.from_address(ptr)
                    if rec.wType == 1:
                        ips.append(socket.inet_ntoa(struct.pack("<I", rec.IpAddress)))
                    ptr = rec.pNext
                self._dnsapi.DnsRecordListFree(rec_ptr, 1)
        except Exception:
            pass
        return ips

    def _poll_once(self):
        if not self._dnsapi:
            return
        try:
            head = ctypes.POINTER(_DNS_CACHE_ENTRY)()
            if not self._dnsapi.DnsGetCacheDataTable(ctypes.byref(head)):
                return
            current_a_domains: set[str] = set()
            current_all_domains: set[str] = set()
            cur = head
            while cur:
                entry = cur.contents
                name = (entry.pszName or "").strip().lower()
                if name and "." in name and not name.endswith(".in-addr.arpa") and not name.endswith(".local"):
                    current_all_domains.add(name)
                    if entry.wType == 1:
                        current_a_domains.add(name)
                cur = entry.pNext

            new_domains = current_all_domains - self._seen_domains
            if not self._initialized:
                # Saat startup: bangun peta IP->domain untuk domain cache awal (dibatasi 80 terbaru agar cepat)
                self._seen_domains.update(current_all_domains)
                self._initialized = True
                for dom in list(current_a_domains)[:120]:
                    if self._stop_event.is_set():
                        break
                    ips = self._resolve_cached_a(dom)
                    if ips:
                        with self._lock:
                            for ip in ips:
                                self._ip_to_domain[ip] = dom
            else:
                for dom in sorted(new_domains):
                    if self._stop_event.is_set():
                        break
                    self._seen_domains.add(dom)
                    ips = self._resolve_cached_a(dom) if dom in current_a_domains else []
                    primary_ip = ips[0] if ips else ""
                    with self._lock:
                        for ip in ips:
                            self._ip_to_domain[ip] = dom
                        self._new_domain_events.append((dom, primary_ip))
        except Exception:
            pass

    def _loop(self):
        while not self._stop_event.is_set():
            t0 = time.time()
            self._poll_once()
            wait_s = max(0.1, 1.0 - (time.time() - t0))
            self._stop_event.wait(wait_s)

    def lookup_domain(self, ip: str) -> str:
        if not ip:
            return ""
        with self._lock:
            return self._ip_to_domain.get(ip, "")

    def pop_new_domains(self) -> list[tuple[str, str]]:
        with self._lock:
            items = list(self._new_domain_events)
            self._new_domain_events.clear()
            return items


dns_monitor = BackgroundDnsMonitor()


# --- Native ICMP Ping Sub-ms Background Monitor ---
def _icmp_ping_once(ip_str: str, timeout_ms: int = config.ICMP_TIMEOUT_MS) -> tuple[int, float | str]:
    """Mengirim 1 paket ICMP Echo langsung via iphlpapi.dll + presisi sub-ms via perf_counter."""
    if not ip_str or ip_str.startswith("127."):
        return 0, ""
    handle = None
    try:
        ip_int = struct.unpack("<I", socket.inet_aton(ip_str))[0]
        handle = _iphlpapi.IcmpCreateFile()
        if not handle or handle == wintypes.HANDLE(-1).value:
            return 0, ""
        payload = b"mhcping3"
        reply_buf = ctypes.create_string_buffer(ctypes.sizeof(_ICMP_ECHO_REPLY) + len(payload) + 64)
        t0 = time.perf_counter()
        res = _iphlpapi.IcmpSendEcho(handle, ip_int, payload, len(payload), None, reply_buf, len(reply_buf), timeout_ms)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if res > 0:
            reply = _ICMP_ECHO_REPLY.from_buffer(reply_buf)
            if reply.Status == 0:
                if reply.RoundTripTime > 0:
                    return 1, round(float(reply.RoundTripTime), 2)
                # Jika <1ms (dibulatkan 0 oleh Windows), pakai elapsed perf_counter yang realistis (<1.0ms)
                return 1, round(min(0.99, max(0.1, elapsed_ms)), 2)
        return 0, ""
    except Exception:
        return 0, ""
    finally:
        if handle:
            try:
                _iphlpapi.IcmpCloseHandle(handle)
            except Exception:
                pass


class BackgroundPingMonitor:
    def __init__(self):
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.gateway_ip: str = ""
        self.gateway_ok: int = 0
        self.gateway_ms: float | str = ""
        self.internet_ok: int = 0
        self.internet_ms: float | str = ""

    def set_gateway_ip(self, gw_ip: str):
        with self._lock:
            self.gateway_ip = gw_ip or ""

    def get_latest(self) -> dict:
        with self._lock:
            return {
                "gateway_ping_ok": self.gateway_ok,
                "gateway_ping_ms": self.gateway_ms,
                "internet_ping_ok": self.internet_ok,
                "internet_ping_ms": self.internet_ms,
            }

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._loop, name="PingMonitor", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.0)

    def _loop(self):
        next_inet = 0.0
        while not self._stop_event.is_set():
            t0 = time.time()
            with self._lock:
                gw = self.gateway_ip
            ok, ms = _icmp_ping_once(gw) if gw else (0, "")
            with self._lock:
                self.gateway_ok = ok
                self.gateway_ms = ms
            if t0 >= next_inet:
                iok, ims = _icmp_ping_once(config.INTERNET_PING_TARGET)
                with self._lock:
                    self.internet_ok = iok
                    self.internet_ms = ims
                next_inet = t0 + config.INTERNET_PING_INTERVAL
            self._stop_event.wait(max(0.05, config.GATEWAY_PING_INTERVAL - (time.time() - t0)))


ping_monitor = BackgroundPingMonitor()


# --- Helper Registry & Profil Hardware ---
def _read_reg_str(root, path: str, value_name: str, default: str = "") -> str:
    try:
        with winreg.OpenKey(root, path) as key:
            val, _ = winreg.QueryValueEx(key, value_name)
            return sanitize_csv_text(str(val), max_len=100) if val is not None else default
    except Exception:
        return default


def _get_cpu_model_name() -> str:
    val = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "ProcessorNameString")
    return val or sanitize_csv_text(platform.processor() or "unknown", max_len=100)


def _get_os_install_date() -> str:
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as key:
            val, _ = winreg.QueryValueEx(key, "InstallDate")
            if val:
                return time.strftime("%Y-%m-%d", time.localtime(int(val)))
    except Exception:
        pass
    return ""


def _get_bios_and_board_info() -> dict:
    bios_path = r"HARDWARE\DESCRIPTION\System\BIOS"
    return {
        "bios_release_date": _read_reg_str(winreg.HKEY_LOCAL_MACHINE, bios_path, "BIOSReleaseDate"),
        "motherboard_manufacturer": _read_reg_str(winreg.HKEY_LOCAL_MACHINE, bios_path, "BaseBoardManufacturer"),
        "motherboard_product": _read_reg_str(winreg.HKEY_LOCAL_MACHINE, bios_path, "BaseBoardProduct"),
    }


def _get_all_gpu_names() -> list[str]:
    """Mendeteksi SEMUA GPU terpasang (baik iGPU di CPU maupun dGPU eksternal)."""
    gpu_root = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    gpus: list[str] = []
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, gpu_root) as root:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                    if not sub.isdigit():
                        continue
                    name = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, f"{gpu_root}\\{sub}", "DriverDesc")
                    if name and name not in gpus:
                        gpus.append(name)
                except OSError:
                    break
    except Exception:
        pass
    return gpus


def get_primary_network_details() -> dict:
    default_info = {
        "net_interface_name": "unknown",
        "ip_address": "127.0.0.1",
        "subnet_mask": "",
        "mac_address": "",
        "net_is_up": 0,
        "net_link_speed_mbps": 0,
    }
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        candidates = []
        for iface, addr_list in addrs.items():
            ipv4, netmask, mac = "", "", ""
            for addr in addr_list:
                if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                    ipv4 = addr.address
                    netmask = addr.netmask or ""
                elif getattr(psutil, "AF_LINK", -1) == addr.family:
                    mac = (addr.address or "").replace("-", ":").upper()
            if not ipv4:
                continue
            st = stats.get(iface)
            is_up = 1 if (st and st.isup) else 0
            speed = int(st.speed) if (st and st.speed is not None) else 0
            iface_low = iface.lower()
            is_virtual = any(k in iface_low for k in ("vethernet", "vmware", "virtualbox", "wsl", "loopback", "tailscale", "zerotier", "radmin"))
            score = (is_up * 20) + (0 if ipv4.startswith("169.254.") else 10) + (-8 if is_virtual else 5) + (2 if speed > 0 else 0)
            candidates.append((score, {
                "net_interface_name": sanitize_csv_text(iface, max_len=64),
                "ip_address": ipv4,
                "subnet_mask": netmask,
                "mac_address": mac,
                "net_is_up": is_up,
                "net_link_speed_mbps": speed,
            }))
        if candidates:
            candidates.sort(key=lambda item: item[0], reverse=True)
            return candidates[0][1]
        default_info["ip_address"] = socket.gethostbyname(socket.gethostname())
    except Exception:
        pass
    return default_info


def _get_gateway_dns_dhcp(target_ip: str) -> dict:
    result = {"default_gateway": "", "dns_primary": "", "dns_secondary": "", "dhcp_enabled": 0}
    if not target_ip or target_ip.startswith("127."):
        return result
    reg_path = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path) as root:
            idx = 0
            while True:
                try:
                    subkey_name = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                with winreg.OpenKey(root, subkey_name) as subkey:
                    def _read(name: str, default=None):
                        try:
                            val, _ = winreg.QueryValueEx(subkey, name)
                            return val
                        except FileNotFoundError:
                            return default
                    dhcp = int(bool(_read("EnableDHCP", 0)))
                    ips = _read("DhcpIPAddress") if dhcp else _read("IPAddress")
                    ip_list = [ips] if isinstance(ips, str) else (ips if isinstance(ips, list) else [])
                    if target_ip in ip_list:
                        gw = _read("DhcpDefaultGateway") if dhcp else _read("DefaultGateway")
                        gw_str = gw[0] if isinstance(gw, list) and gw else (str(gw) if gw else "")
                        dns_raw = _read("DhcpNameServer") if dhcp else _read("NameServer")
                        dns_parts = [x for x in str(dns_raw or "").replace(",", " ").split() if x]
                        result["default_gateway"] = gw_str
                        result["dns_primary"] = dns_parts[0] if len(dns_parts) > 0 else ""
                        result["dns_secondary"] = dns_parts[1] if len(dns_parts) > 1 else ""
                        result["dhcp_enabled"] = dhcp
                        return result
    except Exception:
        pass
    return result


def refresh_gateway_cache(target_ip: str, force: bool = False) -> str:
    global _cached_gateway_ip, _cached_gateway_ts
    now = time.time()
    if force or (now - _cached_gateway_ts) >= 60.0 or not _cached_gateway_ip:
        info = _get_gateway_dns_dhcp(target_ip)
        _cached_gateway_ip = info["default_gateway"]
        _cached_gateway_ts = now
        ping_monitor.set_gateway_ip(_cached_gateway_ip)
    return _cached_gateway_ip


def collect_system_profile_row(now_ts: str | None = None) -> dict:
    """Mengembalikan 1 baris Unified CSV bertipe record_type='system_profile'."""
    ts = now_ts or time.strftime("%Y-%m-%d %H:%M:%S")
    net_info = get_primary_network_details()
    tcp_extra = _get_gateway_dns_dhcp(net_info["ip_address"])
    ping_monitor.set_gateway_ip(tcp_extra["default_gateway"])
    bios_info = _get_bios_and_board_info()

    try:
        ram_total_gb = round(psutil.virtual_memory().total / (1024 ** 3), 2)
    except Exception:
        ram_total_gb = _win32_memory_fallback()["ram_total_gb"]
    try:
        disk_c_total_gb = round(psutil.disk_usage("C:\\").total / (1024 ** 3), 2)
    except Exception:
        disk_c_total_gb = 0.0
    disk_d_total_gb: float | str = ""
    if os.path.exists("D:\\"):
        try:
            disk_d_total_gb = round(psutil.disk_usage("D:\\").total / (1024 ** 3), 2)
        except Exception:
            disk_d_total_gb = ""

    gpus = hw_monitor.gpu_names or _get_all_gpu_names()
    try:
        phys_cores = psutil.cpu_count(logical=False) or (os.cpu_count() or 0)
    except Exception:
        phys_cores = os.cpu_count() or 0
    try:
        log_threads = psutil.cpu_count(logical=True) or (os.cpu_count() or 0)
    except Exception:
        log_threads = os.cpu_count() or 0

    return {
        "timestamp": ts,
        "computer_id": config.COMPUTER_ID,
        "mac_address": net_info["mac_address"],
        "ip_address": net_info["ip_address"],
        "record_type": "system_profile",
        "category": "hardware_profile",
        "event_type": "daily_profile",
        "username": sanitize_csv_text(os.environ.get("USERNAME") or getpass.getuser(), max_len=64),
        "os_name": sanitize_csv_text(platform.system(), max_len=32),
        "os_version": sanitize_csv_text(platform.version(), max_len=32),
        "os_release": sanitize_csv_text(platform.release(), max_len=32),
        "os_architecture": sanitize_csv_text(platform.machine(), max_len=32),
        "os_install_date": _get_os_install_date(),
        "bios_release_date": bios_info["bios_release_date"],
        "motherboard_manufacturer": bios_info["motherboard_manufacturer"],
        "motherboard_product": bios_info["motherboard_product"],
        "cpu_name": _get_cpu_model_name(),
        "cpu_physical_cores": phys_cores,
        "cpu_logical_threads": log_threads,
        "ram_total_gb": ram_total_gb,
        "gpu_count": len(gpus),
        "gpu_names": sanitize_csv_text("; ".join(gpus), max_len=200),
        "has_gpu_monitor": 1 if (hw_monitor.has_nvml or hw_monitor.has_pdh_gpu) else 0,
        "has_temp_monitor": 1 if hw_monitor.has_pdh_temp else 0,
        "disk_c_total_gb": disk_c_total_gb,
        "disk_d_total_gb": disk_d_total_gb,
        "net_interface_name": net_info["net_interface_name"],
        "subnet_mask": net_info["subnet_mask"],
        "default_gateway": tcp_extra["default_gateway"],
        "dns_primary": tcp_extra["dns_primary"],
        "dns_secondary": tcp_extra["dns_secondary"],
        "dhcp_enabled": tcp_extra["dhcp_enabled"],
        "is_disrupted": 0,
    }


def _get_disk_space_info() -> tuple[float, float, float | str]:
    c_pct, c_free, d_free = 0.0, 0.0, ""
    try:
        u = psutil.disk_usage("C:\\")
        c_pct, c_free = round(u.percent, 1), round(u.free / (1024 ** 3), 2)
    except Exception:
        pass
    if os.path.exists("D:\\"):
        try:
            d_free = round(psutil.disk_usage("D:\\").free / (1024 ** 3), 2)
        except Exception:
            d_free = ""
    return c_pct, c_free, d_free


def _get_disk_io_rates() -> tuple[float, float, float, float]:
    global _prev_disk_io, _prev_disk_ts
    now = time.time()
    try:
        cur = psutil.disk_io_counters()
        if cur is None:
            return 0.0, 0.0, 0.0, 0.0
        if _prev_disk_io is not None and now > _prev_disk_ts:
            dt = now - _prev_disk_ts
            r_kb = round((cur.read_bytes - _prev_disk_io.read_bytes) / 1024 / dt, 1)
            w_kb = round((cur.write_bytes - _prev_disk_io.write_bytes) / 1024 / dt, 1)
            r_io = round((cur.read_count - _prev_disk_io.read_count) / dt, 1)
            w_io = round((cur.write_count - _prev_disk_io.write_count) / dt, 1)
        else:
            r_kb, w_kb, r_io, w_io = 0.0, 0.0, 0.0, 0.0
        _prev_disk_io = cur
        _prev_disk_ts = now
        return max(0.0, r_kb), max(0.0, w_kb), max(0.0, r_io), max(0.0, w_io)
    except Exception:
        return 0.0, 0.0, 0.0, 0.0


def _get_network_rates() -> dict:
    global _prev_net_io, _prev_net_ts
    now = time.time()
    res = {
        "net_down_kbps": 0.0, "net_up_kbps": 0.0,
        "net_packets_recv_per_sec": 0.0, "net_packets_sent_per_sec": 0.0,
        "net_err_in": 0, "net_err_out": 0, "net_drop_in": 0, "net_drop_out": 0,
    }
    try:
        cur = psutil.net_io_counters()
        if cur is None:
            return res
        if _prev_net_io is not None and now > _prev_net_ts:
            dt = now - _prev_net_ts
            res["net_down_kbps"] = max(0.0, round((cur.bytes_recv - _prev_net_io.bytes_recv) / 1024 / dt, 1))
            res["net_up_kbps"] = max(0.0, round((cur.bytes_sent - _prev_net_io.bytes_sent) / 1024 / dt, 1))
            res["net_packets_recv_per_sec"] = max(0.0, round((cur.packets_recv - _prev_net_io.packets_recv) / dt, 1))
            res["net_packets_sent_per_sec"] = max(0.0, round((cur.packets_sent - _prev_net_io.packets_sent) / dt, 1))
        res["net_err_in"] = int(cur.errin)
        res["net_err_out"] = int(cur.errout)
        res["net_drop_in"] = int(cur.dropin)
        res["net_drop_out"] = int(cur.dropout)
        _prev_net_io = cur
        _prev_net_ts = now
    except Exception:
        pass
    return res


def _get_visible_window_pids() -> tuple[set[int], int]:
    visible_pids: set[int] = set()
    win_count = 0

    def _cb(hwnd, lparam):
        nonlocal win_count
        try:
            if _user32.IsWindowVisible(hwnd) and _user32.GetWindowTextLengthW(hwnd) > 0:
                win_count += 1
                pid = wintypes.DWORD()
                _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
                if pid.value:
                    visible_pids.add(int(pid.value))
        except Exception:
            pass
        return True

    try:
        _user32.EnumWindows(_WNDENUMPROC(_cb), 0)
    except Exception:
        pass
    return visible_pids, win_count


def _get_foreground_info() -> tuple[str, str, int]:
    app_name, win_title, fg_pid = "unknown", "unknown", 0
    try:
        hwnd = _user32.GetForegroundWindow()
        if hwnd:
            length = _user32.GetWindowTextLengthW(hwnd)
            if length > 0:
                buf = ctypes.create_unicode_buffer(length + 1)
                _user32.GetWindowTextW(hwnd, buf, length + 1)
                cleaned = sanitize_csv_text(buf.value, max_len=100)
                if cleaned:
                    win_title = cleaned
            pid = wintypes.DWORD()
            _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value:
                fg_pid = int(pid.value)
                app_name = _proc_name_by_pid.get(fg_pid) or psutil.Process(fg_pid).name()
    except Exception:
        pass
    return app_name, win_title, fg_pid


def _query_processes_fast() -> list[tuple[int, int, str, int, int, int, int, int, int]]:
    """Membaca semua proses (pid, ppid, name, cpu_ticks, ws_bytes, threads, handles, read_b, write_b)."""
    procs: list[tuple[int, int, str, int, int, int, int, int, int]] = []
    try:
        buf_size = 1024 * 1024
        buf = ctypes.create_string_buffer(buf_size)
        ret_len = wintypes.ULONG()
        status = _ntdll.NtQuerySystemInformation(5, buf, buf_size, ctypes.byref(ret_len))
        attempts = 0
        while status == 0xC0000004 and attempts < 6:
            buf_size = max(ret_len.value + 65536, buf_size * 2)
            buf = ctypes.create_string_buffer(buf_size)
            status = _ntdll.NtQuerySystemInformation(5, buf, buf_size, ctypes.byref(ret_len))
            attempts += 1
        if status != 0:
            raise OSError(f"NtQuerySystemInformation status={hex(status & 0xFFFFFFFF)}")

        offset = 0
        base = ctypes.addressof(buf)
        while offset < buf_size:
            spi = _SYSTEM_PROCESS_INFORMATION.from_address(base + offset)
            pid = int(spi.UniqueProcessId or 0)
            ppid = int(spi.InheritedFromUniqueProcessId or 0)
            name = ctypes.wstring_at(spi.ImageName.Buffer, spi.ImageName.Length // 2) if spi.ImageName.Buffer else "System Idle Process"
            procs.append((
                pid, ppid, name,
                int(spi.UserTime + spi.KernelTime),
                int(spi.WorkingSetSize),
                int(spi.NumberOfThreads),
                int(spi.HandleCount),
                int(spi.ReadTransferCount),
                int(spi.WriteTransferCount),
            ))
            if spi.NextEntryOffset == 0:
                break
            offset += spi.NextEntryOffset
        return procs
    except Exception:
        # Fallback aman via psutil bila NtQuerySystemInformation gagal pada versi Windows tertentu
        fallback: list[tuple[int, int, str, int, int, int, int, int, int]] = []
        for p in psutil.process_iter(["pid", "ppid", "name", "cpu_times", "memory_info", "num_threads", "num_handles"]):
            try:
                info = p.info
                ct = info.get("cpu_times")
                ticks = int(((getattr(ct, "user", 0.0) + getattr(ct, "system", 0.0)) * 10_000_000)) if ct else 0
                mi = info.get("memory_info")
                ws = int(getattr(mi, "rss", 0)) if mi else 0
                fallback.append((
                    int(info.get("pid") or 0),
                    int(info.get("ppid") or 0),
                    info.get("name") or "proc",
                    ticks,
                    ws,
                    int(info.get("num_threads") or 0),
                    int(info.get("num_handles") or 0),
                    0,
                    0,
                ))
            except Exception:
                continue
        return fallback


def _get_service_start_type(svc_name: str) -> str:
    cached = _service_start_type_cache.get(svc_name)
    if cached is not None:
        return cached
    st_type = "unknown"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, f"SYSTEM\\CurrentControlSet\\Services\\{svc_name}") as k:
            val, _ = winreg.QueryValueEx(k, "Start")
            st_type = _SERVICE_START_MAP.get(int(val), "unknown")
    except Exception:
        pass
    _service_start_type_cache[svc_name] = st_type
    return st_type


def _query_services_fast() -> list[tuple[str, str, str, int]]:
    """Membaca semua Windows Services (~5.6ms) via EnumServicesStatusExW."""
    out: list[tuple[str, str, str, int]] = []
    scm = None
    try:
        scm = _advapi32.OpenSCManagerW(None, None, _SC_MANAGER_ENUMERATE_SERVICE)
        if not scm:
            return out
        needed, count, resume = wintypes.DWORD(0), wintypes.DWORD(0), wintypes.DWORD(0)
        _advapi32.EnumServicesStatusExW(scm, _SC_ENUM_PROCESS_INFO, _SERVICE_WIN32, _SERVICE_STATE_ALL, None, 0, ctypes.byref(needed), ctypes.byref(count), ctypes.byref(resume), None)
        if needed.value == 0:
            return out
        buf = ctypes.create_string_buffer(needed.value + 4096)
        resume = wintypes.DWORD(0)
        if _advapi32.EnumServicesStatusExW(scm, _SC_ENUM_PROCESS_INFO, _SERVICE_WIN32, _SERVICE_STATE_ALL, buf, len(buf), ctypes.byref(needed), ctypes.byref(count), ctypes.byref(resume), None):
            arr = ctypes.cast(buf, ctypes.POINTER(_ENUM_SERVICE_STATUS_PROCESSW))
            for i in range(count.value):
                nm = arr[i].lpServiceName or ""
                if not nm:
                    continue
                disp = arr[i].lpDisplayName or nm
                st = _SERVICE_STATE_MAP.get(int(arr[i].ServiceStatusProcess.dwCurrentState), "unknown")
                pid = int(arr[i].ServiceStatusProcess.dwProcessId)
                out.append((nm, disp, st, pid))
    except Exception:
        pass
    finally:
        if scm:
            try:
                _advapi32.CloseServiceHandle(scm)
            except Exception:
                pass
    return out


def _sample_processes_and_services(
    now_ts: str,
    mac_addr: str,
    ip_addr: str,
    fg_pid: int,
    visible_pids: set[int],
    full_proc_snapshot: bool,
    full_stopped_svc_snapshot: bool,
) -> tuple[dict, list[dict]]:
    """Menggabungkan seluruh proses, aplikasi UI, dan Windows Services dalam 1 skema record_type='process_service'
    dengan kolom category ('application' | 'service' | 'background_process') dan resource lengkap (CPU/RAM/Disk IO).
    """
    global _prev_proc_times, _prev_proc_io, _prev_proc_info, _prev_proc_ts, _proc_name_by_pid, _prev_service_statuses
    now = time.time()
    procs_raw = _query_processes_fast()
    svcs_raw = _query_services_fast()

    # 1. Petakan PID -> daftar Windows Services yang berjalan di PID tsb
    services_by_pid: dict[int, list[tuple[str, str, str]]] = {}
    running_svc_cnt = 0
    stopped_svc_cnt = 0
    svc_changes_cnt = 0
    curr_svc_statuses: dict[str, str] = {}
    had_prev_svc = bool(_prev_service_statuses)
    changed_svcs: set[str] = set()

    for svc_name, disp_name, status, svc_pid in svcs_raw:
        curr_svc_statuses[svc_name] = status
        if status == "running":
            running_svc_cnt += 1
        elif status == "stopped":
            stopped_svc_cnt += 1
        if had_prev_svc and _prev_service_statuses.get(svc_name) != status:
            svc_changes_cnt += 1
            changed_svcs.add(svc_name)
        if svc_pid > 0:
            services_by_pid.setdefault(svc_pid, []).append((svc_name, disp_name, status))

    _prev_service_statuses = curr_svc_statuses

    # 2. Hitung metrik per PID (CPU%, RAM MB, Disk Read/Write KB/s, Thread, Handle)
    dt = now - _prev_proc_ts if _prev_proc_ts > 0 and now > _prev_proc_ts else 0.0
    had_prev_proc = bool(_prev_proc_info)
    new_proc_times: dict[int, int] = {}
    new_proc_io: dict[int, tuple[int, int]] = {}
    new_proc_info: dict[int, tuple[str, int]] = {}
    new_proc_names: dict[int, str] = {}

    proc_metrics_by_pid: dict[int, dict] = {}
    max_cpu, max_ws = -1.0, -1
    top_cpu = ("none", 0, 0.0)
    top_mem = ("none", 0, 0.0)
    total_threads, total_handles, visible_app_cnt = 0, 0, 0
    unified_rows: list[dict] = []

    for pid, ppid, raw_name, cpu_ticks, ws_bytes, thr, hnd, r_bytes, w_bytes in procs_raw:
        if pid == 0 or raw_name.lower() == "system idle process":
            continue
        name = sanitize_csv_text(raw_name, max_len=64) or "proc"
        new_proc_times[pid] = cpu_ticks
        new_proc_io[pid] = (r_bytes, w_bytes)
        new_proc_info[pid] = (name, ppid)
        new_proc_names[pid] = name
        total_threads += thr
        total_handles += hnd

        cpu = 0.0
        r_kbps, w_kbps = 0.0, 0.0
        if dt > 0 and pid in _prev_proc_times:
            cpu = round(((max(0, cpu_ticks - _prev_proc_times[pid]) / 10_000_000.0) / dt) * 100.0, 1)
            pr, pw = _prev_proc_io.get(pid, (r_bytes, w_bytes))
            r_kbps = round(max(0, r_bytes - pr) / 1024.0 / dt, 1)
            w_kbps = round(max(0, w_bytes - pw) / 1024.0 / dt, 1)

        mem_mb = round(ws_bytes / (1024 ** 2), 1)
        is_vis = 1 if pid in visible_pids else 0
        is_fg = 1 if (fg_pid and pid == fg_pid) else 0
        if is_vis:
            visible_app_cnt += 1

        if cpu > max_cpu:
            max_cpu = cpu
            top_cpu = (name, pid, cpu)
        if ws_bytes > max_ws:
            max_ws = ws_bytes
            top_mem = (name, pid, mem_mb)

        pm = {
            "pid": pid, "ppid": ppid, "name": name, "cpu": cpu, "mem_mb": mem_mb,
            "r_kbps": r_kbps, "w_kbps": w_kbps, "thr": thr, "hnd": hnd,
            "is_vis": is_vis, "is_fg": is_fg,
            "is_started": had_prev_proc and (pid not in _prev_proc_info),
        }
        proc_metrics_by_pid[pid] = pm

        # Jika PID ini adalah host Windows Service -> emit baris ber-category='service' (lengkap resource!)
        hosted_svcs = services_by_pid.get(pid)
        if hosted_svcs:
            is_shared = 1 if len(hosted_svcs) > 1 else 0
            pid_active_svc = (
                pm["is_started"]
                or cpu >= config.PROCESS_ACTIVE_CPU_THRESHOLD
                or mem_mb >= config.SERVICE_ACTIVE_MEM_MB_THRESHOLD
                or (r_kbps + w_kbps) >= config.PROCESS_ACTIVE_IO_KBPS_THRESHOLD
            )
            for svc_name, disp_name, svc_status in hosted_svcs:
                is_chg = svc_name in changed_svcs
                if is_chg or pid_active_svc or full_proc_snapshot:
                    ev = "state_change" if is_chg else ("started" if pm["is_started"] else ("full_snapshot" if full_proc_snapshot else "active"))
                    unified_rows.append({
                        "timestamp": now_ts,
                        "computer_id": config.COMPUTER_ID,
                        "mac_address": mac_addr,
                        "ip_address": ip_addr,
                        "record_type": "process_service",
                        "category": "service",
                        "event_type": ev,
                        "pid": pid,
                        "parent_pid": ppid,
                        "process_name": name,
                        "service_name": sanitize_csv_text(svc_name, max_len=64),
                        "service_display_name": sanitize_csv_text(disp_name, max_len=100),
                        "service_status": svc_status,
                        "service_start_type": _get_service_start_type(svc_name),
                        "is_shared_svchost": is_shared,
                        "has_visible_window": is_vis,
                        "is_foreground": is_fg,
                        "proc_cpu_percent": cpu,
                        "proc_memory_mb": mem_mb,
                        "proc_disk_read_kbps": r_kbps,
                        "proc_disk_write_kbps": w_kbps,
                        "proc_thread_count": thr,
                        "proc_handle_count": hnd,
                        "is_disrupted": 0,
                    })
        else:
            # Non-service: bedakan 'application' (punya jendela UI) vs 'background_process'
            cat = "application" if (is_vis == 1 or is_fg == 1) else "background_process"
            is_active = (
                cat == "application"
                or pm["is_started"]
                or cpu >= config.PROCESS_ACTIVE_CPU_THRESHOLD
                or mem_mb >= config.PROCESS_ACTIVE_MEM_MB_THRESHOLD
                or (r_kbps + w_kbps) >= config.PROCESS_ACTIVE_IO_KBPS_THRESHOLD
            )
            if is_active or full_proc_snapshot:
                ev = "started" if pm["is_started"] else ("full_snapshot" if full_proc_snapshot else "active")
                unified_rows.append({
                    "timestamp": now_ts,
                    "computer_id": config.COMPUTER_ID,
                    "mac_address": mac_addr,
                    "ip_address": ip_addr,
                    "record_type": "process_service",
                    "category": cat,
                    "event_type": ev,
                    "pid": pid,
                    "parent_pid": ppid,
                    "process_name": name,
                    "has_visible_window": is_vis,
                    "is_foreground": is_fg,
                    "proc_cpu_percent": cpu,
                    "proc_memory_mb": mem_mb,
                    "proc_disk_read_kbps": r_kbps,
                    "proc_disk_write_kbps": w_kbps,
                    "proc_thread_count": thr,
                    "proc_handle_count": hnd,
                    "is_disrupted": 0,
                })

    # 3. Proses yang baru keluar (exited) pada detik ini
    if had_prev_proc:
        for old_pid, (old_name, old_ppid) in _prev_proc_info.items():
            if old_pid not in new_proc_info:
                unified_rows.append({
                    "timestamp": now_ts,
                    "computer_id": config.COMPUTER_ID,
                    "mac_address": mac_addr,
                    "ip_address": ip_addr,
                    "record_type": "process_service",
                    "category": "background_process",
                    "event_type": "exited",
                    "pid": old_pid,
                    "parent_pid": old_ppid,
                    "process_name": old_name,
                    "proc_cpu_percent": 0.0,
                    "proc_memory_mb": 0.0,
                    "proc_disk_read_kbps": 0.0,
                    "proc_disk_write_kbps": 0.0,
                    "is_disrupted": 0,
                })

    # 4. Windows Services berstatus stopped / pid=0 (saat berubah status ATAU snapshot penuh tiap 5 menit)
    for svc_name, disp_name, svc_status, svc_pid in svcs_raw:
        if svc_pid > 0:
            continue
        is_chg = svc_name in changed_svcs
        if is_chg or full_stopped_svc_snapshot:
            unified_rows.append({
                "timestamp": now_ts,
                "computer_id": config.COMPUTER_ID,
                "mac_address": mac_addr,
                "ip_address": ip_addr,
                "record_type": "process_service",
                "category": "service",
                "event_type": "state_change" if is_chg else "full_snapshot",
                "pid": 0,
                "service_name": sanitize_csv_text(svc_name, max_len=64),
                "service_display_name": sanitize_csv_text(disp_name, max_len=100),
                "service_status": svc_status,
                "service_start_type": _get_service_start_type(svc_name),
                "is_shared_svchost": 0,
                "proc_cpu_percent": 0.0,
                "proc_memory_mb": 0.0,
                "proc_disk_read_kbps": 0.0,
                "proc_disk_write_kbps": 0.0,
                "is_disrupted": 0,
            })

    _prev_proc_times = new_proc_times
    _prev_proc_io = new_proc_io
    _prev_proc_info = new_proc_info
    _prev_proc_ts = now
    _proc_name_by_pid = new_proc_names
    global _last_proc_metrics_by_pid
    _last_proc_metrics_by_pid = proc_metrics_by_pid

    if max_cpu <= 0.0 and top_mem[0] != "none":
        top_cpu = (top_mem[0], top_mem[1], 0.0)

    summary = {
        "process_count": len(new_proc_info),
        "thread_count": total_threads,
        "handle_count_total": total_handles,
        "visible_app_process_count": visible_app_cnt,
        "running_services_count": running_svc_cnt,
        "stopped_services_count": stopped_svc_cnt,
        "service_changes_in_sec": svc_changes_cnt,
        "top_cpu_process_name": top_cpu[0],
        "top_cpu_process_pid": top_cpu[1],
        "top_cpu_process_percent": top_cpu[2],
        "top_mem_process_name": top_mem[0],
        "top_mem_process_pid": top_mem[1],
        "top_mem_process_mb": top_mem[2],
    }
    return summary, unified_rows


def _sample_network_flows(
    now_ts: str,
    mac_addr: str,
    ip_addr: str,
    include_active_snapshot: bool,
) -> tuple[int, int, list[dict]]:
    """Merekam interaksi jaringan (koneksi TCP/UDP keluar-masuk + domain website dari DNS Cache)
    dalam skema Unified CSV record_type='network_flow'.
    """
    global _prev_connections
    rows: list[dict] = []
    tcp_total = 0
    tcp_est = 0
    curr_conns: dict[tuple, dict] = {}

    try:
        conns = psutil.net_connections(kind="inet")
        tcp_total = len(conns)
        for c in conns:
            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            status = c.status or ("UDP" if proto == "UDP" else "")
            if status == psutil.CONN_ESTABLISHED:
                tcp_est += 1
            # Hanya lacak koneksi yang punya alamat tujuan (remote) untuk flow keluar/masuk
            if not c.raddr:
                continue
            lip = c.laddr.ip if c.laddr else ""
            lport = c.laddr.port if c.laddr else 0
            rip = c.raddr.ip
            rport = c.raddr.port
            pid = int(c.pid or 0)
            pname = _proc_name_by_pid.get(pid, "system" if pid in (0, 4) else "unknown")

            if rip.startswith("127.") or rip == "::1" or rip == lip:
                direction = "local"
            elif lport < 1024 and rport >= 1024:
                direction = "inbound"
            else:
                direction = "outbound"

            key = (proto, lip, lport, rip, rport, pid)
            rdomain = dns_monitor.lookup_domain(rip)
            curr_conns[key] = {
                "proto": proto, "direction": direction,
                "lip": lip, "lport": lport, "rip": rip, "rport": rport,
                "rdomain": rdomain, "status": status, "pid": pid, "pname": pname,
            }

        had_prev = bool(_prev_connections)
        for key, info in curr_conns.items():
            is_new = (not had_prev) or (key not in _prev_connections)
            if is_new or (include_active_snapshot and info["status"] == psutil.CONN_ESTABLISHED):
                ev = "conn_opened" if is_new else "conn_active"
                pm = _last_proc_metrics_by_pid.get(info["pid"], {})
                rows.append({
                    "timestamp": now_ts,
                    "computer_id": config.COMPUTER_ID,
                    "mac_address": mac_addr,
                    "ip_address": ip_addr,
                    "record_type": "network_flow",
                    "category": "tcp_connection" if info["proto"] == "TCP" else "udp_connection",
                    "event_type": ev,
                    "pid": info["pid"],
                    "parent_pid": pm.get("ppid", 0),
                    "process_name": info["pname"],
                    "has_visible_window": pm.get("is_vis", 0),
                    "is_foreground": pm.get("is_fg", 0),
                    "proc_cpu_percent": pm.get("cpu", 0.0),
                    "proc_memory_mb": pm.get("mem_mb", 0.0),
                    "proc_disk_read_kbps": pm.get("r_kbps", 0.0),
                    "proc_disk_write_kbps": pm.get("w_kbps", 0.0),
                    "proc_thread_count": pm.get("thr", 0),
                    "proc_handle_count": pm.get("hnd", 0),
                    "protocol": info["proto"],
                    "direction": info["direction"],
                    "local_ip": info["lip"],
                    "local_port": info["lport"],
                    "remote_ip": info["rip"],
                    "remote_port": info["rport"],
                    "remote_domain": info["rdomain"] or "-",
                    "conn_status": info["status"],
                    "is_disrupted": 0,
                })

        # Koneksi yang baru tutup (conn_closed)
        if had_prev:
            for key, info in _prev_connections.items():
                if key not in curr_conns:
                    pm = _last_proc_metrics_by_pid.get(info["pid"], {})
                    rows.append({
                        "timestamp": now_ts,
                        "computer_id": config.COMPUTER_ID,
                        "mac_address": mac_addr,
                        "ip_address": ip_addr,
                        "record_type": "network_flow",
                        "category": "tcp_connection" if info["proto"] == "TCP" else "udp_connection",
                        "event_type": "conn_closed",
                        "pid": info["pid"],
                        "parent_pid": pm.get("ppid", 0),
                        "process_name": info["pname"],
                        "has_visible_window": pm.get("is_vis", 0),
                        "is_foreground": pm.get("is_fg", 0),
                        "proc_cpu_percent": pm.get("cpu", 0.0),
                        "proc_memory_mb": pm.get("mem_mb", 0.0),
                        "proc_disk_read_kbps": pm.get("r_kbps", 0.0),
                        "proc_disk_write_kbps": pm.get("w_kbps", 0.0),
                        "proc_thread_count": pm.get("thr", 0),
                        "proc_handle_count": pm.get("hnd", 0),
                        "protocol": info["proto"],
                        "direction": info["direction"],
                        "local_ip": info["lip"],
                        "local_port": info["lport"],
                        "remote_ip": info["rip"],
                        "remote_port": info["rport"],
                        "remote_domain": info["rdomain"] or dns_monitor.lookup_domain(info["rip"]) or "-",
                        "conn_status": "CLOSED",
                        "is_disrupted": 0,
                    })

        _prev_connections = curr_conns
    except Exception:
        pass

    # Tambahkan domain website baru yang muncul di DNS cache pada detik ini
    for dom, dom_ip in dns_monitor.pop_new_domains():
        rows.append({
            "timestamp": now_ts,
            "computer_id": config.COMPUTER_ID,
            "mac_address": mac_addr,
            "ip_address": ip_addr,
            "record_type": "network_flow",
            "category": "dns_query",
            "event_type": "dns_access",
            "protocol": "DNS",
            "direction": "dns",
            "local_ip": ip_addr,
            "remote_ip": dom_ip,
            "remote_domain": sanitize_csv_text(dom, max_len=120),
            "conn_status": "DNS_CACHED",
            "is_disrupted": 0,
        })

    return tcp_total, tcp_est, rows


def collect_tick_rows(
    full_proc_snapshot: bool = False,
    full_stopped_svc_snapshot: bool = False,
    include_active_net_snapshot: bool = False,
) -> tuple[dict, list[dict]]:
    """Mengumpulkan seluruh baris 1 detik (telemetry + process_service + network_flow) untuk 1 CSV tunggal."""
    now_ts = time.strftime("%Y-%m-%d %H:%M:%S")
    now_epoch = time.time()

    net_details = get_primary_network_details()
    mac_addr = net_details["mac_address"]
    ip_addr = net_details["ip_address"]
    refresh_gateway_cache(ip_addr)
    net_rates = _get_network_rates()
    ping_data = ping_monitor.get_latest()

    global _pdh_swap_disabled
    try:
        cpu_pct = round(psutil.cpu_percent(interval=None), 1)
    except Exception:
        cpu_pct = 0.0
    try:
        cpu_times = psutil.cpu_times_percent(interval=None)
        cpu_user_pct = round(getattr(cpu_times, "user", 0.0), 1)
        cpu_sys_pct = round(getattr(cpu_times, "system", 0.0), 1)
    except Exception:
        cpu_user_pct, cpu_sys_pct = 0.0, 0.0
    try:
        freq = psutil.cpu_freq()
        cpu_freq_mhz = round(freq.current, 1) if freq else 0.0
    except Exception:
        cpu_freq_mhz = 0.0

    mem_fb = None
    try:
        vm = psutil.virtual_memory()
        mem_pct = round(vm.percent, 1)
        mem_used_gb = round(vm.used / (1024 ** 3), 2)
        mem_avail_gb = round(vm.available / (1024 ** 3), 2)
    except Exception:
        mem_fb = _win32_memory_fallback()
        mem_pct = mem_fb["mem_pct"]
        mem_used_gb = mem_fb["mem_used_gb"]
        mem_avail_gb = mem_fb["mem_avail_gb"]

    if not _pdh_swap_disabled:
        try:
            swap = psutil.swap_memory()
            swap_pct = round(swap.percent, 1)
            swap_used_gb = round(swap.used / (1024 ** 3), 2)
        except Exception:
            _pdh_swap_disabled = True
            if mem_fb is None:
                mem_fb = _win32_memory_fallback()
            swap_pct = mem_fb["swap_pct"]
            swap_used_gb = mem_fb["swap_used_gb"]
    else:
        if mem_fb is None:
            mem_fb = _win32_memory_fallback()
        swap_pct = mem_fb["swap_pct"]
        swap_used_gb = mem_fb["swap_used_gb"]

    try:
        uptime_s = max(0, round(now_epoch - psutil.boot_time()))
    except Exception:
        try:
            uptime_s = int(_kernel32.GetTickCount64() // 1000)
        except Exception:
            uptime_s = 0

    hw_data = hw_monitor.sample()
    disk_c_pct, disk_c_free, disk_d_free = _get_disk_space_info()
    disk_r_kb, disk_w_kb, disk_r_iops, disk_w_iops = _get_disk_io_rates()

    visible_pids, open_win_count = _get_visible_window_pids()
    fg_app, fg_title, fg_pid = _get_foreground_info()
    ps_summary, ps_rows = _sample_processes_and_services(
        now_ts=now_ts,
        mac_addr=mac_addr,
        ip_addr=ip_addr,
        fg_pid=fg_pid,
        visible_pids=visible_pids,
        full_proc_snapshot=full_proc_snapshot,
        full_stopped_svc_snapshot=full_stopped_svc_snapshot,
    )

    tcp_total, tcp_est, net_flow_rows = _sample_network_flows(
        now_ts=now_ts,
        mac_addr=mac_addr,
        ip_addr=ip_addr,
        include_active_snapshot=include_active_net_snapshot,
    )

    telemetry_row = {
        "timestamp": now_ts,
        "computer_id": config.COMPUTER_ID,
        "mac_address": mac_addr,
        "ip_address": ip_addr,
        "record_type": "telemetry",
        "category": "system_metrics",
        "event_type": "tick_1s",
        "net_interface_name": net_details["net_interface_name"],
        "net_is_up": net_details["net_is_up"],
        "net_link_speed_mbps": net_details["net_link_speed_mbps"],
        "net_down_kbps": net_rates["net_down_kbps"],
        "net_up_kbps": net_rates["net_up_kbps"],
        "net_packets_recv_per_sec": net_rates["net_packets_recv_per_sec"],
        "net_packets_sent_per_sec": net_rates["net_packets_sent_per_sec"],
        "net_err_in": net_rates["net_err_in"],
        "net_err_out": net_rates["net_err_out"],
        "net_drop_in": net_rates["net_drop_in"],
        "net_drop_out": net_rates["net_drop_out"],
        "tcp_connections_count": tcp_total,
        "tcp_established_count": tcp_est,
        "gateway_ping_ok": ping_data["gateway_ping_ok"],
        "gateway_ping_ms": ping_data["gateway_ping_ms"] if ping_data["gateway_ping_ok"] else -1.0,
        "internet_ping_ok": ping_data["internet_ping_ok"],
        "internet_ping_ms": ping_data["internet_ping_ms"] if ping_data["internet_ping_ok"] else -1.0,
        "cpu_percent": cpu_pct,
        "cpu_user_percent": cpu_user_pct,
        "cpu_system_percent": cpu_sys_pct,
        "cpu_freq_mhz": cpu_freq_mhz,
        "memory_percent": mem_pct,
        "memory_used_gb": mem_used_gb,
        "memory_available_gb": mem_avail_gb,
        "swap_percent": swap_pct,
        "swap_used_gb": swap_used_gb,
        "uptime_seconds": uptime_s,
        "gpu_percent": hw_data["gpu_percent"] if hw_data["gpu_percent"] != "" else 0.0,
        "gpu_secondary_percent": hw_data["gpu_secondary_percent"] if hw_data["gpu_secondary_percent"] != "" else 0.0,
        "gpu_mem_used_mb": hw_data["gpu_mem_used_mb"] if hw_data["gpu_mem_used_mb"] != "" else 0.0,
        "gpu_mem_total_mb": hw_data["gpu_mem_total_mb"] if hw_data["gpu_mem_total_mb"] != "" else 0.0,
        "gpu_temperature_c": hw_data["gpu_temperature_c"] if hw_data["gpu_temperature_c"] != "" else 0.0,
        "cpu_temperature_c": hw_data["cpu_temperature_c"] if hw_data["cpu_temperature_c"] != "" else 0.0,
        "disk_c_used_percent": disk_c_pct,
        "disk_c_free_gb": disk_c_free,
        "disk_d_free_gb": disk_d_free if disk_d_free != "" else 0.0,
        "disk_io_read_kbps": disk_r_kb,
        "disk_io_write_kbps": disk_w_kb,
        "disk_io_read_iops": disk_r_iops,
        "disk_io_write_iops": disk_w_iops,
        "process_count": ps_summary["process_count"],
        "thread_count": ps_summary["thread_count"],
        "handle_count_total": ps_summary["handle_count_total"],
        "running_services_count": ps_summary["running_services_count"],
        "stopped_services_count": ps_summary["stopped_services_count"],
        "service_changes_in_sec": ps_summary["service_changes_in_sec"],
        "foreground_app": sanitize_csv_text(fg_app, max_len=64) or "unknown",
        "foreground_pid": fg_pid,
        "foreground_title": fg_title,
        "open_window_count": open_win_count,
        "visible_app_process_count": ps_summary["visible_app_process_count"],
        "top_cpu_process_name": ps_summary["top_cpu_process_name"],
        "top_cpu_process_pid": ps_summary["top_cpu_process_pid"],
        "top_cpu_process_percent": ps_summary["top_cpu_process_percent"],
        "top_mem_process_name": ps_summary["top_mem_process_name"],
        "top_mem_process_pid": ps_summary["top_mem_process_pid"],
        "top_mem_process_mb": ps_summary["top_mem_process_mb"],
        "is_disrupted": 0,
    }

    # Denormalisasi PENUH (One-Big-Table ZERO NULL):
    # Tempelkan seluruh profil PC + seluruh telemetri 1 detik ke SETIAP baris di detik ini!
    shared_context = {}
    if _cached_profile_fields:
        shared_context.update(_cached_profile_fields)
    shared_context.update(telemetry_row)

    # Baris telemetry membawa profil PC penuh
    full_telemetry_row = dict(shared_context)
    full_telemetry_row["record_type"] = "telemetry"
    full_telemetry_row["category"] = "system_metrics"
    full_telemetry_row["event_type"] = "tick_1s"

    batch = [full_telemetry_row]
    for r in ps_rows:
        merged = dict(shared_context)
        merged.update(r)
        batch.append(merged)
    for r in net_flow_rows:
        merged = dict(shared_context)
        merged.update(r)
        batch.append(merged)

    return full_telemetry_row, batch


def get_active_columns() -> list[str]:
    """Menentukan daftar kolom aktif sesuai hasil auto-detect hardware PC ini.
    Hardware/sensor yang TIDAK ada di PC ini tidak dibuatkan kolom kosongnya.
    """
    skip: set[str] = set()
    if not hw_monitor.has_pdh_temp:
        skip.add("cpu_temperature_c")
    if not (hw_monitor.has_nvml or hw_monitor.has_pdh_gpu):
        skip.update({"gpu_percent", "gpu_secondary_percent", "gpu_mem_used_mb", "gpu_mem_total_mb", "gpu_temperature_c"})
    else:
        if len(hw_monitor.gpu_names) < 2:
            skip.add("gpu_secondary_percent")
        if not hw_monitor.has_nvml:
            skip.update({"gpu_mem_used_mb", "gpu_mem_total_mb", "gpu_temperature_c"})
    if not os.path.exists("D:\\"):
        skip.update({"disk_d_total_gb", "disk_d_free_gb"})
    return [c for c in config.UNIFIED_COLUMNS if c not in skip]


def warm_up(wait_for_ip_seconds: float = 0.0) -> str:
    """Inisialisasi auto-detect hardware, identitas PC, profil tetap, thread ping, & thread DNS cache."""
    global _cached_profile_fields
    deadline = time.time() + max(0.0, wait_for_ip_seconds)
    net_info = get_primary_network_details()
    while time.time() < deadline and (not net_info["ip_address"] or net_info["ip_address"].startswith("127.") or net_info["ip_address"].startswith("169.254.")):
        time.sleep(0.5)
        net_info = get_primary_network_details()

    slug = config.set_pc_slug(net_info["ip_address"])
    refresh_gateway_cache(net_info["ip_address"], force=True)
    hw_monitor.init_autodetect()
    ping_monitor.start()
    dns_monitor.start()

    prof = collect_system_profile_row()
    _cached_profile_fields = {
        k: v for k, v in prof.items()
        if k not in ("record_id", "timestamp", "record_type", "category", "event_type")
    }

    try:
        psutil.cpu_percent(interval=None)
        psutil.cpu_times_percent(interval=None)
        psutil.swap_memory()
        _get_disk_io_rates()
        _get_network_rates()
        _sample_processes_and_services(
            time.strftime("%Y-%m-%d %H:%M:%S"),
            net_info["mac_address"],
            net_info["ip_address"],
            0, set(), False, False,
        )
    except Exception:
        pass
    return slug


def shutdown_monitors():
    ping_monitor.stop()
    dns_monitor.stop()
    hw_monitor.close()
