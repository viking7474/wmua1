# myJB checkm8 tool (fork of openra1n)

Booter checkm8 (A7–A11) chạy Windows/Linux/macOS, phục vụ nhánh checkm8 của myJB.
Khác biệt so với openra1n gốc:

- **Gộp `boot.py` vào binary C** — không cần chạy python3 riêng sau khi pwn:
  sau khi boot PongoOS, tool tự gửi chuỗi palera1n (`fuse lock`, `sep auto`,
  `modload` KPF, `palera1n_flags`, `ramdisk`, `overlay`, `xargs rootdev=md0`, `bootx`).
- **Chế độ `--legacy`** — chuỗi checkra1n 0.12.4b cho iOS 12.0–14.8.1
  (KPF legacy + ramdisk loader, `kpf_flags`, không overlay), theo đúng flow
  `pongoterm.c` của ra1npoc15.
- Binary tên `myjb_ktool(.exe)`, build Windows bằng MinGW trong CI.

## Trạng thái

- [x] checkm8 (gaster) + boot PongoOS + chuỗi palera1n trong 1 binary
- [x] Chuỗi legacy checkra1n 0.12.4b (`--legacy`) — đã jailbreak thành công trên máy iOS 12–14
- [x] Windows driver guard + repair — USB Monitor 2.2 nhúng package libusbK,
      có nút Install / Repair + auto-bind watcher cho 1227/1338/4141; CLI đọc driver
      PnP thực tế và từ chối chạy I/O nếu target vẫn là WINUSB/driver khác
- [ ] myJB stage trong legacy ramdisk (v1: fakefs) — nguồn `stage/`, build CI
      `build-stage.yml`; cách thay trực tiếp `/payload` phá bước cài rootfs
      (xem mục Payloads), hướng mới: hook `/pstage0`
- [ ] Tích hợp myJB (loader/kdev) — xem `../../Checkm8_myJB_Integration.md` (C4–C6)
- [ ] Payload pin + checksum (C2)

## Usage (Windows)

0. Đưa thiết bị vào **DFU**.
1. **Driver (bắt buộc):** mở `WinRain.UsbMonitor.exe` 2.2 → **Driver diagnostics**.
   Cả DFU `05AC:1227` và PongoOS `05AC:4141` phải báo **libusbK**.
   - Nếu DFU đang là `WINUSB`/Apple INF, bấm **Install / Repair libusbK** và chấp
     nhận UAC. Monitor nhúng sẵn INF/CAT + toàn bộ file libusbK amd64/x86 + cert,
     nên không cần driver kit rời cho luồng bình thường.
   - Trước khi chạy CLI, bấm **Start auto-bind watcher** và giữ Monitor mở. Watcher
     chỉ theo dõi `05AC:1227/1338/4141`; nếu Windows bind PongoOS sang driver khác
     lúc re-enumerate, helper elevated force-bind libusbK.
   - Normal `05AC:12A8` và Recovery `05AC:1281` không bị repair helper target.
   - Fallback cho debug repo: `tools\fix_driver.cmd` hoặc
     `tools\force_driver_bind.ps1 -Watch`; Zadig vẫn là fallback thủ công.
2. Có thể kiểm tra độc lập trước khi chạy bằng `myjb_ktool.exe --driver-check`.
   Lệnh này chỉ đọc PnP: nếu có target 1227/1338/4141 thì yêu cầu **Started +
   problem=0 + libusbK**, in service/INF/provider/class và thoát; nó không bắt đầu
   exploit/boot USB I/O. Sau đó chạy `myjb_ktool.exe` bình thường. Trên Windows,
   CLI vẫn tự kiểm tra binding PnP trước mọi đường I/O: nếu target hiện có không
   báo libusbK (ví dụ service `WINUSB`, Apple INF), hoặc PnP status không xác định,
   CLI **fail-closed** và dừng. Khi chờ
   PongoOS, CLI cũng kiểm tra PnP kể cả khi libusb chưa enumerate được node; nếu 4141
   bind sai, nó cho auto-bind watcher tối đa 5 giây để sửa rồi mới tiếp tục hoặc dừng.
   Nếu libusb mở được node trong một race nhưng PnP binding chưa được xác nhận, CLI
   đóng handle ngay và không gọi `libusb_set_configuration`/callback exploit.
   Sau trigger checkm8 cuối trên Windows, CLI cho DFU re-enumerated một cửa sổ settle
   500 ms sau khi PnP đã báo Started + libusbK, rồi revalidate trước lần `libusb_open`
   đầu tiên. Timing reset của các exploit stage trước đó không bị thay đổi.
   - iOS 15+: chạy mặc định (palera1n boot).
   - iOS 12.0–14.8.1: chạy `myjb_ktool.exe --legacy` (checkra1n 0.12.4b boot);
     thêm `-L`/`--legacy-verbose` nếu cần verbose boot (màn hình hiện log -v).
     Máy clean sẽ tự boot vào loader checkra1n trên ramdisk (mở app "checkra1n"
     để cài bootstrap/Sileo như bình thường).
3. Nếu một lần chạy trước đã pwn thành công nhưng lỗi/crash ở reconnect sau trigger,
   process CLI mới có thể thấy serial DFU chứa `YOLO:checkra1n` nhưng không còn
   `SRTG`. CLI giờ parse lại CPID từ `CPID:xxxx`, nhận diện trạng thái already-pwned,
   bỏ qua việc chạy checkm8 lần nữa và đi thẳng sang upload PongoOS.
4. Thiết bị re-enumerate "Pongo USB Device" (05AC 4141). USB Monitor auto-bind
   watcher nên chuyển node sang libusbK nếu Windows chọn driver khác. CLI không còn
   chờ vô hạn khi Windows đã thấy PongoOS nhưng binding sai; sau thời gian grace 5s
   nó dừng với chẩn đoán driver rõ ràng.
5. Thiết bị boot vào jailbreak (palera1n rootless `/var/jb`, hoặc checkra1n loader
   với `--legacy`). Cài bootstrap như bình thường.

> Lưu ý: checkm8 là semi-tethered — mỗi lần reboot phải chạy lại tool.

## Windows driver (nguyên nhân treo + khắc phục)

Windows chỉ cho user-mode mở raw USB khi node được bind driver `libusbK`/`WinUSB`.
Gói `winra1n_mobile_device.inf` (trích từ driver pack của WinRa1n 2.1) khai báo
đúng 3 hardware ID — `USB\VID_05AC&PID_1227` (DFU), `...PID_1338` và `...PID_4141`
(PongoOS). Package được thêm vào DriverStore (máy-wide), nhưng trên máy có Apple driver
rank cao hơn thì chỉ thêm package **không đảm bảo** node hiện tại sẽ đổi sang libusbK.
`tools\fix_driver.cmd` vì vậy gọi thêm `tools\force_driver_bind.ps1`, dùng API
Windows `UpdateDriverForPlugAndPlayDevices` với cờ FORCE cho đúng ba hardware ID.
Tùy chọn `-Watch` tiếp tục kiểm tra khi node DFU/PongoOS re-enumerate và chỉ ép lại
nếu binding đang hoạt động không còn được báo là libusbK.

- Kiểm tra ưu tiên: USB Monitor 2.2 → Active drivers. Target node kỳ vọng
  Class/Service/Provider báo libusbK và PnP status Started. CLI dùng cùng nguyên tắc
  preflight và không coi `Started + WINUSB` là trạng thái hợp lệ.
- Gỡ kit khi cần: `pnputil /enum-drivers` để lấy tên `oemXX.inf`, rồi
  `pnputil /delete-driver oemXX.inf /uninstall`.
- Chi tiết phân tích (offset ZIP, nội dung INF, cert tự ký, quy trình WinRa1n):
  `../../WinRa1n2.1_analysis.md` mục 12.

## Debug log (khi cửa sổ tự đóng)

Mọi log (bản không màu) được ghi vào `myjb_ktool.log` **cạnh exe**. Nếu tool
crash, log có thêm dòng `[FATAL]` kèm mã lỗi; log kết thúc bằng `[EXIT] process
exit code N`. Khi lỗi xảy ra mà chạy bằng double-click, cửa sổ sẽ dừng lại ở
"Press Enter to close this window..." để kịp đọc. Gửi kèm `myjb_ktool.log` khi
báo lỗi để chẩn đoán (đặc biệt với lỗi "tự thoát").

## Build

CI: `.github/workflows/build-checkm8.yml` (windows + linux artifacts),
`.github/workflows/build-stage.yml` (macOS; build `myjb_stage` arm64 ký ad-hoc
kèm entitlements — stage chạy trong legacy ramdisk).

Artifact `myjb-ktool-windows` còn chứa `windows-build-info.txt` (Git commit,
`MYJB_KTOOL_VERSION` trong source và SHA-256 của EXE). Trước khi thử lại,
giải nén artifact mới, kiểm tra dòng `ktool version: 2.2.1-driver-r2` trong log
và đối chiếu với `windows-build-info.txt`; bản cũ không có dòng này sẽ không
chứa phần nhận diện `YOLO:checkra1n`/DFU settle mới.

Local:

```sh
# Windows (cross, cần MinGW + libusb MinGW package):
make LIBUSB=1 WINDOWS_CROSS=1 LIBUSB_MINGW=/path/to/libusb-1.0.27

# Linux:
sudo apt install libusb-1.0-0-dev
make LIBUSB=1

# macOS (IOKit backend — upload payload cần bản libusb):
make
```

## Payloads

- `pongoOS_shellcode.bin` (+ `shellcode.bin`, `Pongo.bin`) — PongoOS
- `checkra1n-kpf-ploosh.bin` — KPF của checkra1n build cho PongoOS (dump từ palera1n v2.0.0 beta 8)
- `ramdisk.bin`, `overlay.bin` (binpack) — bootstrap palera1n (iOS 15+)
- `legacy_kpf.bin` — KPF gốc checkra1n 0.12.4b (nguồn: kho `headers/` của
  [ra1npoc15](https://github.com/kok3shidoll/ra1npoc)) — dùng cho `--legacy` (iOS 12–14)
- `legacy_ramdisk.bin` — ramdisk loader checkra1n 0.12.4b (stock, git 441edf1)
  với **10-byte vá gate loaderd** tại `/payload` (sha1 patched
  `179d82e6a29d96bbe0aa4af65acff328c974953c`, image sha256
  `e0c0e7d7…272af2b`): bỏ whitelist CDHash client — nop csops tbnz @0x8448,
  force dispatch branch @0x8688/0x86a0. Same-size in-place, không đổi cấu trúc
  HFS (delta vs stock đúng 10 byte; validate fresh-parse + hash từng bước).
  Bản cũ (stage thay `/payload` + `/payload.real`) **đã bỏ**: bước cài rootfs
  chỉ mang `/payload` sang rootfs, `/payload.real` không theo → chuỗi
  real-system chết trước khi job loaderd đăng ký (loader.app báo
  "Connection invalid"; xem `log.txt` 18/10 dòng 10949–10954). Hướng stage
  kế tiếp (v1 fakefs): hook `/pstage0` (vá string trong `/patch_dyld.ios`)
  để giữ `/payload` nguyên vẹn cho rootfs install.
- `yolo_*.bin` — stage-2 checkm8 per-chip

Kế hoạch: chuyển sang tải artifact có pin + checksum trong CI (như palera1n làm),
không commit binary vào release công khai (xem `Checkm8_myJB_Integration.md` mục C2).

## Attributions / License

- Code: [openra1n](https://github.com/mineek/openra1n) / [gaster](https://github.com/0x7ff/gaster) — Apache-2.0
- Payloads: [palera1n team](https://github.com/palera1n), [ra1npoc15](https://github.com/kok3shidoll/ra1npoc) — xem mục payloads
- Driver package nhúng trong USB Monitor 2.2: libusbK/libwdi-derived INF/CAT + driver files
  (LGPL / upstream attribution preserved), trích nguyên vẹn từ driver pack WinRa1n 2.1;
  Apple driver files trong pack gốc không được nhúng vào Monitor. Các script extract/fix
  vẫn giữ làm fallback cho developer/troubleshooting.
- [checkra1n](https://checkra.in/) — bootROM exploit / KPF
