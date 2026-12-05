# WinRain USB Monitor (Windows x64)

Read-only Windows USB diagnostics, separate from the existing command-line program.
No administrator rights are normally required. It does not change drivers, install
certificates, open raw USB devices or run the existing CLI.

## Download and run

GitHub Actions -> build-checkm8 -> usb-monitor-windows job ->
winrain-usb-monitor-windows artifact. Extract the ZIP and run
`WinRain.UsbMonitor.exe`. The published executable is self-contained (.NET 8);
no local compiler or .NET installation is required. Build and self-test run in CI.

## Reproduce a disconnect/reconnect issue

1. Launch the monitor with Apple devices only checked.
2. Connect the device and observe the list, driver service, PnP status and problem code.
3. Disconnect, allow the list to settle, then reconnect. Repeat several times,
   including the connection that usually fails.
4. If the issue happens, keep the monitor open for a few seconds and export
   diagnostics. Note the approximate time and whether Windows showed the device.
5. Compare with the existing application's log from the same time, if available.

The monitor listens for Windows device-change notifications, debounces scans
and polls every two seconds as a fallback. It compares currently present PnP
instance identities instead of counting stale nodes or merging identical VID/PID
devices. A failed scan keeps the last good snapshot and marks it as stale.

Interpretation:

- No current node: Windows has not reported a matching USB device in the last
  successful snapshot. Check the cable, port and physical connection.
- Problem / Not started: Windows has reported a PnP state requiring investigation.
  Record the driver service, class and problem code; do not replace drivers blindly.
- Started: Windows reports a started PnP node. This does not prove that libusb
  can open the device, that an interface is free, or that the application will work.
- A scan error is not a disconnect. Very brief disconnect/reconnect sequences can
  occur between snapshots and are not guaranteed to be individually recorded.

The export contains the last snapshot and up to 1000 recent events for all
USB VID/PID nodes, even if the view is filtered. Full PnP instance IDs are omitted.
Review device names and timestamps before sharing.

The existing Windows CLI and its USB backend are unchanged. The monitor is
intended to isolate the Windows-side symptom before deciding on a core fix.
