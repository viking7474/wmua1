# WinRain USB Monitor 2.2 (Windows x64)

Windows USB diagnostics plus an explicit, opt-in driver repair path for the
DFU/PongoOS modes used by the existing CLI. Normal monitoring remains read-only
and normally needs no administrator rights. Driver changes happen only after the
user clicks a repair/watcher button, accepts the warning, and approves UAC.

## Build and download

GitHub Actions -> `build-checkm8` -> `usb-monitor-windows` job ->
`winrain-usb-monitor-windows` artifact. Extract the ZIP and run
`WinRain.UsbMonitor.exe`. The self-contained .NET 8 executable requires no
local compiler or .NET installation.

The single EXE embeds the complete signed WinRa1n/libusbK package needed by its
INF for both amd64 and x86, the catalog, and the extracted signing certificate:

- `libusbK/winra1n_mobile_device.inf`
- `libusbK/winra1n_mobile_device.cat`
- all files under `libusbK/amd64/` and `libusbK/x86/`
- `trust/winra1n_mobile_device.cer`

Apple driver files from the original WinRa1n pack are intentionally not embedded:
this repair targets only `05AC:1227`, `05AC:1338`, and `05AC:4141` and does
not need to replace Normal/Recovery Apple drivers. Before installation the Monitor
checks every embedded driver resource against a pinned SHA-256 value derived from
a fresh extraction of the workspace `WinRa1n2.1.exe`, then checks the embedded
certificate thumbprint. CI self-test fails on any missing, extra, or hash-mismatched
resource.

## Recommended Windows flow

1. Start USB Monitor before entering DFU.
2. Enter DFU and open **Driver diagnostics -> Active drivers**.
3. For `05AC:1227`, the ready state is **Started + libusbK**. If the table shows
   `WINUSB`, an Apple INF such as `oem66.inf`, or another non-libusbK binding,
   the status is **Driver preflight BLOCKED**.
4. Click **Install / Repair libusbK**. The warning explains the system changes.
   After UAC approval, an elevated copy of this same EXE:
   - extracts the embedded package to ProgramData,
   - verifies the embedded certificate thumbprint,
   - adds that certificate to LocalMachine Root and TrustedPublisher if absent,
   - imports the signed INF with `pnputil`,
   - force-binds only present target PIDs 1227/1338/4141,
   - re-reads PnP state and reports success/failure back to the normal UI.
5. Before running the CLI, click **Start auto-bind watcher** and leave USB Monitor
   open. The elevated helper ensures the package is installed, then watches only
   those three target PIDs. If Windows re-enumerates PongoOS as `05AC:4141`
   with the wrong driver, it force-binds libusbK. Closing the Monitor or clicking
   **Stop watcher** stops that helper.
6. Optionally run `myjb_ktool.exe --driver-check` first. It is a Windows-only,
   read-only preflight and never starts exploit/boot USB I/O. Then run the CLI
   only after the DFU row reports **Started + libusbK**. The normal CLI has its
   own fail-closed guard as a second layer and refuses to continue if the target
   binding or PnP status is wrong/unavailable.
7. If anything fails, click **Mark issue**, import `myjb_ktool.log`, optionally
   enable **Include CLI log in export**, and export diagnostics.

The repair buttons do not target Normal mode `05AC:12A8` or Recovery
`05AC:1281`.

## Driver action security / scope

The driver package uses a self-signed catalog certificate. Adding a certificate
to LocalMachine Root / TrustedPublisher changes machine trust configuration, so
the UI always requires an explicit confirmation and Windows UAC. There is no
automatic silent repair when the Monitor starts.

The repair helper is the same signed/build artifact as the Monitor, launched
with an internal helper argument. It accepts no arbitrary hardware ID: only
Apple USB PIDs 1227, 1338 and 4141 are allowed by the implementation. The driver
files are extracted without modifying their bytes so the original catalog can
verify the package.

The older repository scripts `tools/fix_driver.cmd` and
`tools/force_driver_bind.ps1` remain as troubleshooting fallbacks, but they are
not required for the normal 2.2 UI workflow.

## Active drivers

The **Active drivers** tab shows the current PnP devnode properties:

- VID:PID and detected mode
- driver service
- active INF
- provider and version
- driver date
- PnP status and problem code

For target modes 1227/1338/4141, a Started node that does not report libusbK is
also highlighted as a driver warning. Started by itself does not prove the CLI
can use the device.

## SetupAPI history

The **SetupAPI history** tab reads completed candidate-selection sections from
Windows `INF/setupapi.dev.log` every ten seconds. It shows historical
Selected/Outranked status, INF, version/date, matching hardware ID, Driver Rank,
and Signer Score.

This is historical evidence, not a live driver-store ranking. A missing section
is not proof that Windows did not consider a package. Raw instance identifiers,
serial-like suffixes and complete file paths are not copied into the report.

## Compare snapshots

Capture snapshot A and B at two stable observed states. Comparison uses
session-local PnP node aliases and reports changes in known properties including
driver service, INF, provider, version and date. Unknown values are not treated
as driver changes.

## CLI log timeline

Choose the local date of the first CLI timestamp and import `myjb_ktool.log`.
Optional **Auto reload CLI (5s)** rereads a bounded snapshot; it is not a
streaming tail. The CLI log has second precision while Monitor PnP events use
milliseconds, so ordering inside the same CLI second cannot be proven.

## Bounds and privacy

- Monitor history: newest 1000 events.
- CLI import: at most 8 MiB, newest 1500 complete lines.
- SetupAPI history: recent bounded log content, up to 100 completed USB candidate
  sections and up to 100 candidates per retained section.
- Full PnP instance IDs are omitted from exports.
- Imported CLI log lines can contain additional private data and are excluded
  from export unless **Include CLI log in export** is selected.

## Verification

The GitHub Actions self-test covers mode labels, PnP warnings, disconnect /
reconnect tracking, driver metadata/diffs, A/B snapshots, SetupAPI parser
sanitization, CLI timestamp parsing, embedded driver resource completeness,
pinned SHA-256 verification of all embedded driver resources, certificate
thumbprint verification, and a read-only SetupAPI enumeration smoke test. It does not install a driver in CI and does not replace physical USB
testing on the target Windows machine.
