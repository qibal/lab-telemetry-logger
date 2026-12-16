# lab-telemetry-logger

Aplikasi perekam telemetri komputer laboratorium berbasis Windows untuk pengumpulan data beban sumber daya secara berkala. Setiap detik, perekam mencatat penggunaan perangkat keras, jendela aktif, proses berjalan, dan koneksi jaringan ke berkas SQLite harian.

Proyek ini dikembangkan untuk kegiatan Internship 1 di SMK Muthia Harapan Cicalengka (Program Studi D4 Teknik Informatika, Universitas Logistik dan Bisnis Internasional).

## Unduh Binary (Windows)

File executable tidak disimpan di dalam source tree repository. Unduh rilis terbaru (`LabTelemetryLogger_v3.3.exe`) melalui halaman [Releases](https://github.com/qibal/lab-telemetry-logger/releases).

Penggunaan pada komputer laboratorium:

1. Jalankan `LabTelemetryLogger_v3.3.exe` (klik dua kali, atau Run as administrator untuk registrasi auto-start seluruh akun).
2. Program menyalin dirinya ke `C:\LabLogger\` dan mulai merekam ke `C:\LabLogger\output\<HOSTNAME>_<IP>_<YYYY-MM-DD>.db`.
3. Untuk mengekspor hasil ke CSV, jalankan `C:\LabLogger\EXPORT_CSV.bat`.
4. Untuk menghentikan perekaman dan menghapus auto-start, jalankan `C:\LabLogger\UNINSTALL.bat` (folder `output\` tetap dipertahankan).

## Struktur Repository

```text
lab-telemetry-logger/
├── src/
│   ├── main.py        # Entry point, loop 1 detik, self-installer, ekspor CSV, dan uninstall
│   ├── collector.py   # Pengambilan metrik CPU, RAM, GPU, disk, jaringan, proses, dan ping
│   ├── config.py      # Konstanta interval, path kerja, dan definisi 114 kolom skema
│   └── storage.py     # Penulis SQLite harian (tabel lab_logs + 4 SQL view)
├── requirements.txt
├── LICENSE
└── README.md
```

## Skema Data yang Direkam

Setiap berkas `.db` menyimpan satu tabel utama (`lab_logs`) dengan skema adaptif hingga 114 kolom (kolom sensor opsional seperti suhu atau partisi D hanya dibuat bila tersedia di perangkat). Rekaman dibagi ke empat kategori `record_type`:

- `system_profile`: spesifikasi perangkat keras, sistem operasi, dan konfigurasi jaringan saat sesi dimulai.
- `telemetry`: metrik beban sistem per detik (CPU, RAM, GPU, disk I/O, lalu lintas jaringan, latensi ping, jumlah proses, jumlah jendela terbuka, dan `foreground_app`).
- `process_service`: rincian proses aktif per PID.
- `network_flow`: rincian koneksi jaringan aktif per port.

Untuk analisis beban komputer per detik, gunakan view `v_telemetry` atau saring `WHERE record_type = 'telemetry'`. Kolom `is_disrupted` pada skema bernilai bawaan `0` sebagai penanda cadangan untuk pelabelan eksternal dan tidak diisi otomatis oleh perekam.

## Menjalankan dari Source

Kebutuhan: Windows 10/11 dan Python 3.10+.

```bash
pip install -r requirements.txt
```

Uji coba di terminal selama 10 detik:

```bash
python src/main.py --test --duration 10
```

Opsi CLI yang tersedia:

```text
--daemon         Jalankan perekaman di latar belakang
--test           Tampilkan ringkasan metrik per detik di terminal
--duration N     Batasi durasi perekaman selama N detik
--export-csv     Ekspor berkas .db di folder output ke CSV
--export-full    Sertakan ekspor CSV mentah seluruh kolom
--uninstall      Hentikan proses dan hapus entri auto-start
```

## Build Executable

Untuk membangun ulang file `.exe` menggunakan PyInstaller:

```bash
pip install pyinstaller
pyinstaller --onefile --noconsole --name LabTelemetryLogger_v3.3 src/main.py
```

## Catatan Perubahan v3.3

- Menambahkan fallback pembacaan memori via Win32 `GlobalMemoryStatusEx` ketika Windows Performance Counters (`PdhAddEnglishCounterW`) gagal pada citra Windows hasil kloning.
- Menangkap error sesaat pada loop per detik dan mencatatnya ke `logger_error.log` agar perekaman tetap berlanjut.
- Memperbarui prosedur instalasi agar menghentikan proses versi sebelumnya sebelum menyalin binary baru.

## Lisensi

Dirilis di bawah lisensi [MIT](LICENSE).
