# WinRain USB Monitor 2.1 (Windows x64)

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

1. Start USB Monitor 2.1 before connecting the device. Leave "Apple devices only"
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
   date. Optionally select "Auto reload CLI (5s)" to reread the bounded snapshot
   every five seconds. This is not a streaming tail. The original CLI may
   overwrite its log at startup, so preserve a copy before restarting; automatic
   reload replaces the displayed import rather than archiving previous runs.
6. Review the combined timeline. To export it, check "Include CLI log in export"
   (off by default) and then click "Export diagnostics". Review the saved report
   for sensitive contents before sharing. Without the checkbox, only USB
   diagnostics and monitor events are exported.

## Driver diagnostics (2.1)

Open the "Driver diagnostics" tab:

- **Active drivers:** live PnP devnode properties, including active INF,
  provider, version and driver date (UTC). Properties are read using SetupAPI;
  unavailable values are shown as unknown, not interpreted as a missing driver.
  The Apple-only filter changes only the view.
- **SetupAPI history:** automatically reads the latest complete USB candidate
  sections in Windows INF/setupapi.dev.log every ten seconds. Select a section
  to see the historical Selected/Outranked status, INF, version/date, matching
  hardware ID, Driver Rank and Signer Score. Use "Refresh SetupAPI" to reread.
  Historical rankings/signatures are not a current driver-store inventory or
  proof of a current binding or signature validity. No raw log lines, complete
  instance identifiers or file paths are copied into this view.
- **Compare snapshots:** capture A and B at two observed connection states.
  The comparison matches session-local PnP node aliases and reports property
  differences, including driver changes when both values are known. Snapshots
  include all observed USB nodes; filters affect display only. Stale snapshots
  cannot be captured. Captured snapshots are retained until cleared or the
  monitor exits.
- The main timeline reports DRIVER OBSERVATION events when known driver fields
  change for the same PnP instance, including reappearance after removal.
  This does not prove which physical device is present across different
  PnP instance IDs. Unknown values are not asserted to be changes.

The diagnostic export includes active driver properties, sanitized historical
SetupAPI candidate data, saved snapshots A/B and their comparison. SetupAPI
history reads at most the final 4 MiB, retaining up to 100 completed USB install
sections containing candidate records (up to 100 candidates per section).
Incomplete sections and unrecognized formats are omitted. A failed history
read retains the previous results and marks them stale. A missing historical
record is not proof that Windows did not consider a driver. No configuration,
driver ranking policy, signature setting or driver installation is changed.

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
bounded import, timeline ordering, driver metadata comparisons, reappearance,
A/B snapshot comparison, sanitized complete-section SetupAPI parsing and a
read-only SetupAPI enumeration smoke test. Physical
USB behavior still requires testing on the actual Windows machine.
