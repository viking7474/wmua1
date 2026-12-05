using System.Diagnostics;
using System.Drawing;
using System.Text;

namespace WinRain.UsbMonitor;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (DriverRepair.TryHandleHelperArgs(args, out int helperExitCode))
            return helperExitCode;

        if (args.Contains("--self-test", StringComparer.Ordinal))
        {
            int result = 0;
            string report;
            try
            {
                SelfTest();
                report = "PASS: mode labels, PnP observations, driver metadata/diffs, snapshots, embedded driver bundle, SetupAPI history parser, CLI timeline and SetupAPI smoke test.";
            }
            catch (Exception ex)
            {
                result = 1;
                report = "FAIL: " + ex;
            }
            string? reportPath = Environment.GetEnvironmentVariable("WINRAIN_SELF_TEST_REPORT");
            if (!string.IsNullOrWhiteSpace(reportPath))
            {
                try { File.WriteAllText(reportPath, report + Environment.NewLine, Encoding.UTF8); }
                catch { return 1; }
            }
            return result;
        }

        ApplicationConfiguration.Initialize();
        Application.Run(new MonitorForm());
        return 0;
    }

    private static void SelfTest()
    {
        var sample = new UsbDevice(@"USB\VID_05AC&PID_1227\test", "05AC", "1227",
            "Test device", "libusbK", "libusbK devices", "Started", 0,
            new DriverMetadata("oem-test.inf", "libusbK", "3.1.0.0", "2024-01-01"));
        var pongo = sample with { InstanceId = @"USB\VID_05AC&PID_4141\test", Pid = "4141" };
        var recovery = sample with { Pid = "1281" };
        Require(sample.Mode == "DFU" && pongo.Mode == "PongoOS" && recovery.Mode == "Recovery", "mode labels");
        Require((sample with { Pid = "0000" }).Mode == "Apple USB (unclassified)", "unknown Apple ID");
        Require((sample with { Vid = "1234" }).Mode == "Other USB", "non-Apple ID");
        var problem = sample with { Status = "Problem", ProblemCode = 10 };
        var winusb = sample with
        {
            DriverService = "WINUSB",
            DeviceClass = "USBDevice",
            Metadata = new DriverMetadata("oem66.inf", "Apple, Inc.", "552.0.0.0", "2025-04-25")
        };
        var interfaceNode = winusb with { InstanceId = @"USB\VID_05AC&PID_1227&MI_00\test" };
        Require(problem.Warning.Contains("10") && sample.Warning.Length == 0, "PnP warnings");
        Require(winusb.Warning.Contains("requires libusbK") && winusb.RequiresLibusbK, "target driver warning");
        Require(!interfaceNode.RequiresLibusbK, "interface nodes are not repair targets");
        var readyAssessment = DriverRepair.Assess(new[] { new UsbObservation(sample, "N001", DateTimeOffset.UtcNow) });
        var blockedAssessment = DriverRepair.Assess(new[] { new UsbObservation(winusb, "N001", DateTimeOffset.UtcNow) });
        Require(readyAssessment.HasTarget && readyAssessment.Ready, "libusbK preflight ready");
        Require(blockedAssessment.HasTarget && !blockedAssessment.Ready
            && blockedAssessment.Summary.Contains("BLOCKED"), "WINUSB preflight blocked");

        static Dictionary<string, UsbDevice> Snapshot(params UsbDevice[] devices) =>
            devices.ToDictionary(item => item.InstanceId, StringComparer.OrdinalIgnoreCase);

        var t0 = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
        var tracker = new UsbTracker();
        var initial = tracker.Apply(Snapshot(sample), t0, false);
        Require(initial.Any(line => line.StartsWith("BASELINE ")) &&
            !initial.Any(line => line.StartsWith("ARRIVED ")), "initial snapshot");
        Require(!initial.Any(line => line.Contains(sample.InstanceId)), "instance privacy");
        string tag = tracker.Current.Single().Tag;
        Require(tracker.Apply(Snapshot(sample), t0.AddSeconds(1), false).Count == 0, "unchanged scan");
        Require(tracker.Current.Single().FirstSeen == t0, "first observed retained");
        Require(tracker.Apply(Snapshot(problem), t0.AddSeconds(2), false)
            .Any(line => line.StartsWith("CHANGED ")), "status change");
        Require(tracker.Apply(Snapshot(), t0.AddSeconds(3), false)
            .Any(line => line.StartsWith("REMOVED ")), "disconnect");
        Require(tracker.Apply(Snapshot(sample), t0.AddSeconds(4), false)
            .Any(line => line.StartsWith("ARRIVED ")), "reconnect");
        Require(tracker.Current.Single().Tag == tag &&
            tracker.Current.Single().FirstSeen == t0.AddSeconds(4), "reconnect identity and time");
        var second = sample with { InstanceId = sample.InstanceId + "2" };
        tracker.Apply(Snapshot(sample, second), t0.AddSeconds(5), false);
        Require(tracker.Current.Select(item => item.Tag).Distinct().Count() == 2, "identical VID/PID nodes");
        var transition = tracker.Apply(Snapshot(pongo), t0.AddSeconds(6), false);
        Require(transition.Any(line => line.StartsWith("APPLE MODES") &&
            line.Contains("DFU") && line.Contains("PongoOS")), "observed mode set change");
        var gap = tracker.Apply(Snapshot(pongo), t0.AddSeconds(7), true);
        Require(gap.Any(line => line.Contains("continuity")) &&
            tracker.Current.Single().FirstSeen == t0.AddSeconds(7), "scan gap resets observation time");

        var imported = CliLogReader.Parse(
            "== log ==\n[23:59:59] [INFO] sample\n[00:00:01] [WARN] sample\n[EXIT] test\n",
            new DateOnly(2026, 1, 1), TimeZoneInfo.Utc);
        Require(imported.InferredMidnights == 1 && imported.UntimedLines == 2 &&
            imported.Entries[2].Time == new DateTimeOffset(2026, 1, 2, 0, 0, 1, TimeSpan.Zero),
            "CLI date rollover");
        var lines = Timeline.Format(new[]
        {
            new TimelineEntry(new DateTimeOffset(2026, 1, 2, 0, 0, 0, TimeSpan.Zero), "PNP", "marker")
        }, imported.Entries).ToArray();
        Require(lines[^3].Contains("[CLI]") && lines[^2].Contains("marker") &&
            lines[^1].Contains("[CLI]") && lines[0].Contains("not placed"), "timeline order");
        var partial = CliLogReader.Parse("[12:00:00] complete\n[12:00:01] incomplete",
            new DateOnly(2026, 1, 1), TimeZoneInfo.Utc);
        Require(partial.PartialLine && partial.Entries.Count == 1, "partial log snapshot");
        var backward = CliLogReader.Parse("[12:00:01] a\n[12:00:00] b\n[12:00:02] c\n",
            new DateOnly(2026, 1, 1), TimeZoneInfo.Utc);
        Require(backward.BackwardClockChanges == 1 && backward.UntimedLines == 2, "clock ambiguity");
        var capped = CliLogReader.Parse(string.Concat(Enumerable.Repeat("[12:00:00] line\n",
            CliLogReader.MaxLines + 1)), new DateOnly(2026, 1, 1), TimeZoneInfo.Utc);
        Require(capped.TotalLines == CliLogReader.MaxLines + 1 &&
            capped.Entries.Count == CliLogReader.MaxLines, "bounded import");

        DriverDiagnosticsSelfTest.Run();
        DriverRepair.BundleSelfTest();

        // Smoke test: read-only SetupAPI enumeration, no phone required.
        _ = UsbInventory.Read();
    }

    private static void Require(bool condition, string name)
    {
        if (!condition) throw new InvalidOperationException("Self-test failed: " + name);
    }
}

internal sealed class MonitorForm : Form
{
    private readonly Label _summary = MakeLabel();
    private readonly Label _warnings = MakeLabel();
    private readonly Label _scanStatus = MakeLabel();
    private readonly Label _importStatus = MakeLabel();
    private readonly Label _timelineTitle = MakeLabel();
    private readonly DriverDiagnosticsPanel _drivers = new();
    private readonly CheckBox _autoCli = new()
    {
        Text = "Auto reload CLI (5s)", AutoSize = true, Enabled = false
    };
    private readonly System.Windows.Forms.Timer _cliPoll = new() { Interval = 5000 };
    private readonly CheckBox _appleOnly = new() { Text = "Apple devices only", Checked = true, AutoSize = true };
    private readonly Button _refresh = new() { Text = "Refresh", AutoSize = true };
    private readonly Button _mark = new() { Text = "Mark issue", AutoSize = true };
    private readonly Button _export = new() { Text = "Export diagnostics", AutoSize = true };
    private readonly Button _import = new() { Text = "Import CLI log...", AutoSize = true };
    private readonly Button _reload = new() { Text = "Reload log", AutoSize = true, Enabled = false };
    private readonly Button _clear = new() { Text = "Clear import", AutoSize = true, Enabled = false };
    private readonly DateTimePicker _cliDate = new()
    {
        Format = DateTimePickerFormat.Custom, CustomFormat = "yyyy-MM-dd", Width = 125,
        Value = DateTime.Today
    };
    private readonly CheckBox _includeCli = new()
    {
        Text = "Include CLI log in export", AutoSize = true, Enabled = false
    };
    private readonly DataGridView _grid = new()
    {
        Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false,
        AllowUserToDeleteRows = false, AllowUserToResizeRows = false,
        RowHeadersVisible = false, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
        SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false,
        BackgroundColor = SystemColors.Window, BorderStyle = BorderStyle.FixedSingle
    };
    private readonly TextBox _log = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Both,
        WordWrap = false, Font = new Font("Consolas", 9F)
    };
    private readonly System.Windows.Forms.Timer _poll = new() { Interval = 2000 };
    private readonly System.Windows.Forms.Timer _debounce = new() { Interval = 300 };
    private readonly Queue<TimelineEntry> _history = new();
    private readonly UsbTracker _tracker = new();
    private bool _scanInProgress, _rescanPending, _closing, _scanFailed, _importInProgress;
    private string? _lastError, _cliPath;
    private DateTimeOffset? _lastSuccess, _lastNotification;
    private long _scanMs;
    private int _notifications, _historyDropped;
    private CliImport? _cli;

    private static Label MakeLabel() => new() { Dock = DockStyle.Fill, AutoSize = true };

    internal MonitorForm()
    {
        Text = "WinRain USB Monitor 2.2";
        MinimumSize = new Size(980, 600);
        Size = new Size(1370, 850);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 10F);
        AutoScaleMode = AutoScaleMode.Dpi;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 10, Padding = new Padding(12)
        };
        for (int i = 0; i < 10; i++)
            layout.RowStyles.Add(i is 6 or 8
                ? new RowStyle(SizeType.Percent, 50)
                : new RowStyle(SizeType.AutoSize));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        layout.Controls.Add(new Label
        {
            Text = "USB connection diagnostics", AutoSize = true, Dock = DockStyle.Fill,
            Font = new Font("Segoe UI", 17F, FontStyle.Bold)
        }, 0, 0);
        layout.Controls.Add(_summary, 0, 1);
        layout.Controls.Add(_warnings, 0, 2);

        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        actions.Controls.AddRange(new Control[] { _refresh, _mark, _export, _appleOnly });
        layout.Controls.Add(actions, 0, 3);

        var imports = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        imports.Controls.AddRange(new Control[]
        {
            new Label { Text = "CLI first timestamp date (local):", AutoSize = true, Margin = new Padding(3, 8, 3, 3) },
            _cliDate, _import, _reload, _clear, _autoCli, _includeCli
        });
        layout.Controls.Add(imports, 0, 4);
        layout.Controls.Add(_importStatus, 0, 5);

        foreach (var (name, weight, minimum) in new[]
        {
            ("Node ID", 9F, 56), ("VID:PID", 12F, 80), ("Mode", 18F, 100),
            ("First seen", 16F, 100), ("Type", 10F, 64), ("Device name", 25F, 110),
            ("Driver service", 18F, 92), ("Class", 15F, 70), ("PnP status", 16F, 84),
            ("Problem", 9F, 60), ("Warning", 24F, 130)
        })
        {
            int index = _grid.Columns.Add(name, name);
            _grid.Columns[index].FillWeight = weight;
            _grid.Columns[index].MinimumWidth = minimum;
            _grid.Columns[index].SortMode = DataGridViewColumnSortMode.NotSortable;
        }
        layout.Controls.Add(_grid, 0, 6);
        layout.Controls.Add(_timelineTitle, 0, 7);
        layout.Controls.Add(_log, 0, 8);
        layout.Controls.Add(_scanStatus, 0, 9);
        var tabs = new TabControl { Dock = DockStyle.Fill };
        var monitorPage = new TabPage("USB timeline");
        monitorPage.Controls.Add(layout);
        var driversPage = new TabPage("Driver diagnostics");
        driversPage.Controls.Add(_drivers);
        tabs.TabPages.AddRange(new[] { monitorPage, driversPage });
        Controls.Add(tabs);

        _summary.Text = "Waiting for first Windows PnP scan...";
        _warnings.Text = "First seen is the monitor's observation time, not the actual attachment time.";
        _scanStatus.Text = "PnP monitoring is read-only; driver changes require explicit UAC buttons in Driver diagnostics.";
        _importStatus.Text = "No CLI log imported. Choose the local date of its first timestamp before importing.";
        _timelineTitle.Text = "Connection timeline (all USB nodes)";
        _refresh.Click += async (_, _) => await ScanAsync();
        _mark.Click += (_, _) =>
        {
            Append("USER MARK: Issue observed | " + (_tracker.HasSnapshot ? _tracker.AppleModes : "no snapshot")
                + (_scanFailed ? " | snapshot stale" : ""), "MARK");
            RenderTimeline();
        };
        _export.Click += (_, _) => Export();
        _drivers.DiagnosticEvent += message =>
        {
            Append(message, "DRIVER");
            RenderTimeline();
        };
        _appleOnly.CheckedChanged += (_, _) => Render();
        _import.Click += async (_, _) => await ImportAsync();
        _reload.Click += async (_, _) => { if (_cliPath is { } path) await LoadCliAsync(path); };
        _clear.Click += (_, _) =>
        {
            _cli = null;
            _cliPath = null;
            _includeCli.Checked = false;
            _autoCli.Checked = false;
            _importStatus.Text = "No CLI log imported.";
            UpdateImportControls();
            RenderTimeline();
        };
        _cliDate.ValueChanged += (_, _) =>
        {
            if (_cli != null && !_importInProgress)
            {
                _autoCli.Checked = false;
                _importStatus.Text = "Date changed; click Reload log to apply. Current import: " + _cli.Summary;
            }
        };
        _poll.Tick += async (_, _) => await ScanAsync();
        _autoCli.CheckedChanged += (_, _) =>
        {
            if (_autoCli.Checked && _cliPath != null) _cliPoll.Start();
            else _cliPoll.Stop();
        };
        _cliPoll.Tick += async (_, _) =>
        {
            if (_autoCli.Checked && _cliPath is { } path)
                await LoadCliAsync(path, automatic: true);
        };
        _debounce.Tick += async (_, _) =>
        {
            _debounce.Stop();
            int count = _notifications;
            _notifications = 0;
            if (count > 0)
            {
                Append($"Windows device-change notification(s): {count} (generic, not attributed to a node)",
                    "PNP", _lastNotification);
                RenderTimeline();
            }
            await ScanAsync();
        };
        Shown += async (_, _) =>
        {
            Append("Monitor started. Baseline is not a new connection. Mode labels are based on USB IDs.", "MONITOR");
            RenderTimeline();
            _poll.Start();
            _drivers.Start();
            await ScanAsync();
        };
    }

    protected override void WndProc(ref Message m)
    {
        const int WmDeviceChange = 0x0219;
        const int DbtDevnodesChanged = 0x0007;
        const int DbtDeviceArrival = 0x8000;
        const int DbtDeviceRemoveComplete = 0x8004;
        if (m.Msg == WmDeviceChange && !_closing && _debounce != null)
        {
            long code = m.WParam.ToInt64();
            if (code is DbtDevnodesChanged or DbtDeviceArrival or DbtDeviceRemoveComplete)
            {
                _notifications++;
                _lastNotification = DateTimeOffset.Now;
                _debounce.Stop();
                _debounce.Start();
            }
        }
        base.WndProc(ref m);
    }

    private async Task ScanAsync()
    {
        if (_closing) return;
        if (_scanInProgress)
        {
            _rescanPending = true;
            return;
        }
        _scanInProgress = true;
        try
        {
            do
            {
                _rescanPending = false;
                Dictionary<string, UsbDevice> next;
                var sw = Stopwatch.StartNew();
                try
                {
                    next = await Task.Run(UsbInventory.Read);
                }
                catch (Exception ex)
                {
                    if (_closing) return;
                    string error = ex.Message;
                    if (!_scanFailed || error != _lastError)
                    {
                        Append("SCAN ERROR: " + error + " (last good snapshot retained)", "MONITOR");
                        RenderTimeline();
                    }
                    _scanFailed = true;
                    _lastError = error;
                    _drivers.UpdateSnapshot(_tracker.Current, _lastSuccess, true);
                    Render();
                    continue;
                }

                if (_closing) return;
                bool recovered = _scanFailed;
                bool first = !_tracker.HasSnapshot;
                _scanFailed = false;
                _lastError = null;
                _lastSuccess = DateTimeOffset.Now;
                _scanMs = sw.ElapsedMilliseconds;
                if (recovered) Append("SCAN RECOVERED; continuity across the scan gap is unknown.", "MONITOR", _lastSuccess);
                var changes = _tracker.Apply(next, _lastSuccess.Value, recovered);
                _drivers.UpdateSnapshot(_tracker.Current, _lastSuccess, false);
                foreach (string change in changes) Append(change, "PNP", _lastSuccess);
                if (first || recovered || changes.Count != 0)
                {
                    Render();
                    RenderTimeline();
                }
                UpdateScanStatus();
            } while (_rescanPending && !_closing);
        }
        finally { _scanInProgress = false; }
    }

    private IEnumerable<UsbObservation> VisibleDevices() => _tracker.Current
        .Where(item => !_appleOnly.Checked || item.Device.IsApple)
        .OrderBy(item => item.Device.Vid).ThenBy(item => item.Device.Pid)
        .ThenBy(item => item.Device.Kind).ThenBy(item => item.Tag);

    private void Render()
    {
        var visible = VisibleDevices().ToArray();
        string? selected = _grid.CurrentRow?.Tag as string;
        _grid.Rows.Clear();
        foreach (UsbObservation item in visible)
        {
            UsbDevice device = item.Device;
            int index = _grid.Rows.Add(item.Tag, $"{device.Vid}:{device.Pid}", device.Mode,
                item.FirstSeen.ToString("HH:mm:ss.fff"), device.Kind, device.Name,
                device.DriverService, device.DeviceClass, device.Status,
                device.ProblemCode?.ToString() ?? "?", device.Warning);
            var row = _grid.Rows[index];
            row.Tag = item.Tag;
            row.Cells[3].ToolTipText = item.FirstSeen.ToString("O") + " (observed, not exact arrival)";
            row.Cells[6].ToolTipText = device.Metadata?.Summary ?? "Driver metadata unavailable";
            row.Cells[10].ToolTipText = device.Warning;
            if (device.Warning.Length > 0) row.DefaultCellStyle.ForeColor = Color.DarkRed;
            if (item.Tag == selected) _grid.CurrentCell = row.Cells[0];
        }

        _summary.Text = !_tracker.HasSnapshot
            ? "No successful scan yet."
            : $"{visible.Length} shown / {_tracker.Current.Count} USB nodes | Apple modes: {_tracker.AppleModes}"
              + (_scanFailed ? " | STALE: last good scan" : "");
        int warningCount = visible.Count(item => item.Device.Warning.Length > 0);
        _warnings.Text = _scanFailed
            ? "Warning: snapshot stale; a scan failure is not a disconnect."
            : $"{warningCount} visible node(s) with PnP warnings. Started does not prove application access.";
        _warnings.ForeColor = _scanFailed || warningCount > 0 ? Color.DarkRed : SystemColors.ControlText;
        UpdateScanStatus();
    }

    private void UpdateScanStatus()
    {
        string time = _lastSuccess?.ToString("HH:mm:ss.fff") ?? "never";
        _scanStatus.Text = _scanFailed
            ? $"Scan failed | Last successful scan: {time} | See timeline"
            : $"Last scan: {time} ({_scanMs} ms) | PnP monitoring read-only | First seen = observation time";
    }

    private void Append(string message, string source, DateTimeOffset? time = null)
    {
        _history.Enqueue(new TimelineEntry(time ?? DateTimeOffset.Now, source, message));
        while (_history.Count > 1000)
        {
            _history.Dequeue();
            _historyDropped++;
        }
    }

    private void RenderTimeline()
    {
        bool follow = _log.SelectionStart + _log.SelectionLength >= _log.TextLength;
        int oldSelection = _log.SelectionStart;
        _timelineTitle.Text = _cli == null
            ? "Connection timeline (all USB nodes)"
            : "Combined timeline (all USB nodes + imported CLI; CLI clock has second precision)";
        _log.Lines = Timeline.Format(_history, _cli?.Entries ?? Array.Empty<TimelineEntry>()).ToArray();
        _log.SelectionStart = follow ? _log.TextLength : Math.Min(oldSelection, _log.TextLength);
        _log.SelectionLength = 0;
        if (follow) _log.ScrollToCaret();
    }

    private async Task ImportAsync()
    {
        if (_importInProgress) return;
        // Do not let periodic reads race with selection of a different log.
        _autoCli.Checked = false;
        using var dialog = new OpenFileDialog
        {
            Filter = "Log and text files (*.log;*.txt)|*.log;*.txt|All files (*.*)|*.*",
            FileName = "myjb_ktool.log", InitialDirectory = AppContext.BaseDirectory,
            CheckFileExists = true
        };
        if (dialog.ShowDialog(this) == DialogResult.OK)
            await LoadCliAsync(dialog.FileName);
    }

    private async Task LoadCliAsync(string path, bool automatic = false)
    {
        if (_closing || _importInProgress) return;
        _importInProgress = true;
        UpdateImportControls();
        if (!automatic) _importStatus.Text = "Reading a bounded log snapshot...";
        DateOnly date = DateOnly.FromDateTime(_cliDate.Value);
        try
        {
            CliImport imported = await Task.Run(() => CliLogReader.Read(path, date, TimeZoneInfo.Local));
            if (_closing) return;
            bool changed = _cli == null || _cli.Summary != imported.Summary ||
                !_cli.Entries.SequenceEqual(imported.Entries);
            _cli = imported;
            _cliPath = path;
            _importStatus.Text = Path.GetFileName(path) + " | " + imported.Summary
                + $" | Read {DateTime.Now:HH:mm:ss}" + (automatic ? " (auto)" : "");
            if (changed) RenderTimeline();
        }
        catch (Exception ex)
        {
            if (!_closing)
                _importStatus.Text = "Import failed: " + ex.Message
                    + (_cli == null ? "" : " | STALE: previous import retained: " + _cli.Summary);
        }
        finally
        {
            _importInProgress = false;
            if (!_closing) UpdateImportControls();
        }
    }

    private void UpdateImportControls()
    {
        _import.Enabled = !_importInProgress;
        _cliDate.Enabled = !_importInProgress;
        _reload.Enabled = !_importInProgress && _cliPath != null;
        _clear.Enabled = !_importInProgress && _cli != null;
        _includeCli.Enabled = !_importInProgress && _cli != null;
        _autoCli.Enabled = !_importInProgress && _cliPath != null;
    }

    private void Export()
    {
        using var dialog = new SaveFileDialog
        {
            Filter = "Text files (*.txt)|*.txt", FileName = $"usb-diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.txt",
            AddExtension = true, DefaultExt = "txt"
        };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            var report = new StringBuilder();
            report.AppendLine("WinRain USB Monitor 2.2 - Windows USB diagnostics (read-only by default; driver changes require explicit UAC action)");
            report.AppendLine($"Exported: {DateTimeOffset.Now:O}");
            report.AppendLine($"Local time zone: {TimeZoneInfo.Local.Id}");
            report.AppendLine($"Windows version: {Environment.OSVersion.VersionString}");
            report.AppendLine($"Last successful scan: {_lastSuccess?.ToString("O") ?? "never"} ({_scanMs} ms)");
            report.AppendLine($"Snapshot stale: {_scanFailed || !_tracker.HasSnapshot}");
            if (_lastError != null) report.AppendLine("Last scan error: " + _lastError);
            report.AppendLine($"Apple modes (observed set, not device correlation): {_tracker.AppleModes}");
            report.AppendLine("All present USB VID/PID nodes from last successful snapshot (instance IDs omitted):");
            foreach (var item in _tracker.Current.OrderBy(item => item.Tag))
                report.AppendLine($"{item.Tag} {item.Device.Label}: {item.Device.State}; first observed={item.FirstSeen:O}");
            report.AppendLine();
            report.AppendLine($"Timeline (monitor entries retained: {_history.Count}; older entries dropped: {_historyDropped}):");
            bool include = _cli != null && _includeCli.Checked;
            report.AppendLine(include
                ? "Imported CLI log included: " + _cli!.Summary + " | May contain sensitive data. Review before sharing."
                : "Imported CLI log not included. Select Include CLI log in export to include it.");
            foreach (string line in Timeline.Format(_history,
                include ? _cli!.Entries : Array.Empty<TimelineEntry>()))
                report.AppendLine(line);
            _drivers.AppendReport(report);
            File.WriteAllText(dialog.FileName, report.ToString(), Encoding.UTF8);
            MessageBox.Show(this, "Diagnostics saved. Review the report before sharing.", "Export complete",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Export failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        _closing = true;
        _drivers.Stop();
        _cliPoll.Stop();
        _cliPoll.Dispose();
        _poll.Stop();
        _debounce.Stop();
        _poll.Dispose();
        _debounce.Dispose();
        base.OnFormClosed(e);
    }
}
