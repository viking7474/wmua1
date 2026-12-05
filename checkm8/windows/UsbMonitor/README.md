# WinRain USB Monitor 2.0 (Windows x64)

Read-only Windows USB diagnostics, independent of the existing command-line
application. No administrator rights are normally required. It does not change
drivers, install certificates, open raw USB devices or run the CLI.

## Build and download

GitHub Actions -> build-checkm8 -> usb-monitor-windows job ->
winrain-usb-monitor-windows artifact. Extract the ZIP and run
`WinRain.UsbMonitor.exe`. The self-contained .NET 8 build requires no local
compiler or runtime installation. CI publishes the EXE only after the self-test
passes and prints the self-test report in the job log.

## Reproduce a USB disconnect/reconnect issue

1. Start USB Monitor 2.0 before connecting the device. Leave "Apple devices only"
   selected to keep the current-device table focused.
2. Observe VID:PID, Mode, Driver service, PnP status and Problem code during
   ordinary USB connections. Use Refresh if necessary.
3. Disconnect, allow the list to settle, reconnect, and repeat to reproduce
   intermittent recognition. Do not unplug during an active device operation.
4. When the issue appears, click "Mark issue" before changing the connection or
   driver. This inserts a timestamped marker into the monitor timeline.
5. If an application log is available, choose the date of its first timed entry
   in "CLI first timestamp date (local)", then click "Import CLI log..." and
   select the file. "Reload log" rereads the selected file and applies the chosen
   date. It does not continuously tail the file. The original CLI may overwrite
   its log at startup, so preserve a copy before restarting.
6. Review the combined timeline. To export it, check "Include CLI log in export"
   (off by default) and then click "Export diagnostics". Review the saved report
   for sensitive contents before sharing. Without the checkbox, only USB
   diagnostics and monitor events are exported.

## Reading the table

- Mode labels are based on observed VID/PID. Unknown Apple IDs are explicitly
  unclassified; the label does not prove the device's internal state.
- Node ID (N001, etc.) is a session-local alias for a Windows PnP instance.
  Multiple identical VID/PID nodes remain separate. Aliases are not serial
  numbers or physical-device identities across different modes.
- First seen is the time of the first successful snapshot that observed this
  node in its current observed interval; it is not the exact physical attachment
  time. Hover over the cell for the date and offset.
- Problem / Not started / Unavailable: review the Windows PnP status, driver
  service, class and problem code. A missing service name is informational.
- Started: Windows reports a started PnP node. This is not proof that an
  application can open the device or that the interface is available.
- STALE: a failed scan retained the last good snapshot. This is not a removal.
  Observation start times reset after a scan gap because continuity is unknown.
- The Apple-only filter affects the table, not the captured events or export.

## Reading the timeline

- BASELINE: node was present on the first successful scan (not a new attachment).
- ARRIVED / REMOVED: node appeared/disappeared between successful snapshots.
- CHANGED: observed PnP properties changed.
- APPLE MODES: change of the observed set of Apple VID/PID modes. This does not
  infer that two distinct nodes represent the same physical device.
- Windows device-change notifications: generic signals, debounced and counted;
  not attributed to a particular device.
- MARK: manual issue marker.
- MONITOR: scan errors/recovery and monitor messages.
- CLI: imported log records. The CLI format provides only HH:mm:ss, so the
  selected first timestamp date and this Windows machine's local time zone are
  used for alignment. A backward jump greater than 12 hours is treated as an
  inferred midnight. Other backward clock changes make subsequent timestamps
  uncertain. Lines without reliable timestamps are listed separately, not given
  invented times. CLI precision is seconds, monitor precision is milliseconds;
  ordering within a CLI second cannot be established reliably.

Windows device-change notifications request a debounced scan (300 ms), with a
2-second polling fallback. The monitor logs observed state, not every physical
USB event: very brief changes can occur between scans.

## Bounds and privacy

The monitor retains up to 1000 recent events. CLI import reads a bounded snapshot
of up to 8 MiB and retains the newest 1500 complete lines. A trailing incomplete
line is omitted, and import failures preserve the previous import. The export
omits full PnP instance IDs, but device names and timestamps may still be
sensitive. Imported application log lines are kept verbatim, can contain
additional private information, and are excluded from export unless selected.

## Verification

The CI self-test checks mode labels, PnP warning states, baseline, disconnect,
reconnect, multiple identical VID/PID nodes, observation timing after scan gaps,
log timestamp parsing, midnight inference, clock ambiguity, partial log handling,
bounded import, timeline ordering and a read-only SetupAPI smoke test. Physical
USB behavior still requires testing on the actual Windows machine.
