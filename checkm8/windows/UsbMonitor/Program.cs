using System.Drawing;
using System.Text;

namespace WinRain.UsbMonitor;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Contains("--self-test", StringComparer.Ordinal))
        {
            try
            {
                SelfTest();
                return 0;
            }
            catch
            {
                return 1;
            }
        }

        ApplicationConfiguration.Initialize();
        Application.Run(new MonitorForm());
        return 0;
    }

    private static void SelfTest()
    {
        var sample = new UsbDevice(@"USB\VID_1234&PID_5678\test", "1234", "5678",
            "Test device", "testdriver", "USB", "Started", 0);
        var empty = new Dictionary<string, UsbDevice>(StringComparer.OrdinalIgnoreCase);
        var attached = new Dictionary<string, UsbDevice>(empty, StringComparer.OrdinalIgnoreCase)
        {
            [sample.InstanceId] = sample
        };
        var changed = new Dictionary<string, UsbDevice>(attached, StringComparer.OrdinalIgnoreCase)
        {
            [sample.InstanceId] = sample with { Status = "Problem", ProblemCode = 10 }
        };
        var second = sample with { InstanceId = sample.InstanceId + "2" };
        var multiple = new Dictionary<string, UsbDevice>(attached, StringComparer.OrdinalIgnoreCase)
        {
            [second.InstanceId] = second
        };
        Require(UsbChanges.Compare(empty, attached).Single().StartsWith("ARRIVED "));
        Require(UsbChanges.Compare(attached, empty).Single().StartsWith("REMOVED "));
        Require(UsbChanges.Compare(empty, attached).Single().StartsWith("ARRIVED "));
        Require(UsbChanges.Compare(attached, changed).Single().StartsWith("CHANGED "));
        Require(UsbChanges.Compare(attached, multiple).Single().StartsWith("ARRIVED "));
        Require(!UsbChanges.Compare(attached, attached).Any());
        Require(!UsbChanges.Compare(empty, attached).Single().Contains(sample.InstanceId));
        // Smoke test: SetupAPI enumeration must succeed even without a connected phone.
        _ = UsbInventory.Read();
    }

    private static void Require(bool condition)
    {
        if (!condition) throw new InvalidOperationException("USB snapshot self-test failed");
    }
}

internal sealed class MonitorForm : Form
{
    private readonly Label _summary = new() { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };
    private readonly Label _scanStatus = new() { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };
    private readonly CheckBox _appleOnly = new() { Text = "Apple devices only", Checked = true, AutoSize = true };
    private readonly Button _refresh = new() { Text = "Refresh", AutoSize = true };
    private readonly Button _export = new() { Text = "Export diagnostics", AutoSize = true };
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
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical,
        WordWrap = false, Font = new Font("Consolas", 9F)
    };
    private readonly System.Windows.Forms.Timer _poll = new() { Interval = 2000 };
    private readonly System.Windows.Forms.Timer _debounce = new() { Interval = 300 };
    private readonly Queue<string> _history = new();
    private Dictionary<string, UsbDevice> _devices = new(StringComparer.OrdinalIgnoreCase);
    private bool _scanInProgress;
    private bool _rescanPending;
    private bool _closing;
    private bool _hasSnapshot;
    private bool _scanFailed;
    private string? _lastError;
    private DateTimeOffset? _lastSuccess;

    internal MonitorForm()
    {
        Text = "WinRain USB Monitor";
        MinimumSize = new Size(770, 520);
        Size = new Size(1040, 700);
        StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 10F);
        AutoScaleMode = AutoScaleMode.Dpi;

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 7, Padding = new Padding(16) };
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 42));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 38));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 55));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 26));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 45));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 28));
        layout.Controls.Add(new Label
        {
            Text = "USB connection diagnostics", Dock = DockStyle.Fill,
            Font = new Font("Segoe UI", 17F, FontStyle.Bold)
        }, 0, 0);
        layout.Controls.Add(_summary, 0, 1);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false };
        actions.Controls.AddRange(new Control[] { _refresh, _export, _appleOnly });
        layout.Controls.Add(actions, 0, 2);

        foreach (var (name, weight) in new[]
        {
            ("VID:PID", 15F), ("Node", 13F), ("Device name", 30F), ("Driver service", 21F),
            ("Class", 18F), ("PnP status", 20F), ("Problem", 10F)
        })
        {
            int index = _grid.Columns.Add(name, name);
            _grid.Columns[index].FillWeight = weight;
            _grid.Columns[index].SortMode = DataGridViewColumnSortMode.NotSortable;
        }

        layout.Controls.Add(_grid, 0, 3);
        layout.Controls.Add(new Label { Text = "Connection events", Dock = DockStyle.Fill }, 0, 4);
        layout.Controls.Add(_log, 0, 5);
        layout.Controls.Add(_scanStatus, 0, 6);
        Controls.Add(layout);

        _summary.Text = "Waiting for first Windows PnP scan...";
        _scanStatus.Text = "Read-only monitor | PnP presence is not a libusb access test.";
        _refresh.Click += async (_, _) => await ScanAsync();
        _export.Click += (_, _) => Export();
        _appleOnly.CheckedChanged += (_, _) => Render();
        _poll.Tick += async (_, _) => await ScanAsync();
        _debounce.Tick += async (_, _) =>
        {
            _debounce.Stop();
            await ScanAsync();
        };
        Shown += async (_, _) =>
        {
            Append("Monitor started. Only currently present USB VID/PID nodes are listed.");
            _poll.Start();
            await ScanAsync();
        };
    }

    protected override void WndProc(ref Message m)
    {
        const int WmDeviceChange = 0x0219;
        const int DbtDevnodesChanged = 0x0007;
        const int DbtDeviceArrival = 0x8000;
        const int DbtDeviceRemoveComplete = 0x8004;
        if (m.Msg == WmDeviceChange && !_closing)
        {
            long code = m.WParam.ToInt64();
            if (code is DbtDevnodesChanged or DbtDeviceArrival or DbtDeviceRemoveComplete)
            {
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
                try
                {
                    next = await Task.Run(UsbInventory.Read);
                }
                catch (Exception ex)
                {
                    if (_closing) return;
                    string error = ex.Message;
                    if (!_scanFailed || error != _lastError)
                        Append("SCAN ERROR: " + error + " (last good snapshot retained)");
                    _scanFailed = true;
                    _lastError = error;
                    Render();
                    continue;
                }

                if (_closing) return;
                bool recovered = _scanFailed;
                _scanFailed = false;
                _lastError = null;
                _lastSuccess = DateTimeOffset.Now;
                var changes = UsbChanges.Compare(_devices, next).ToArray();
                foreach (string change in changes) Append(change);
                if (recovered) Append("SCAN RECOVERED");
                if (!_hasSnapshot || recovered || changes.Length != 0)
                {
                    _devices = next;
                    _hasSnapshot = true;
                    Render();
                }
                UpdateScanStatus();
            } while (_rescanPending && !_closing);
        }
        finally { _scanInProgress = false; }
    }

    private IEnumerable<UsbDevice> VisibleDevices() => _devices.Values
        .Where(device => !_appleOnly.Checked || device.IsApple)
        .OrderBy(device => device.Vid).ThenBy(device => device.Pid).ThenBy(device => device.Kind)
        .ThenBy(device => device.Name);

    private void Render()
    {
        var visible = VisibleDevices().ToArray();
        _grid.Rows.Clear();
        foreach (UsbDevice device in visible)
            _grid.Rows.Add($"{device.Vid}:{device.Pid}", device.Kind, device.Name,
                device.DriverService, device.DeviceClass, device.Status,
                device.ProblemCode?.ToString() ?? "?");

        _summary.Text = !_hasSnapshot
            ? "No successful scan yet."
            : $"{visible.Length} shown / {_devices.Count} USB nodes | {_devices.Values.Count(device => device.IsApple)} Apple nodes"
              + (_scanFailed ? " | STALE: last good scan" : "");
        UpdateScanStatus();
    }

    private void UpdateScanStatus()
    {
        string time = _lastSuccess?.ToString("HH:mm:ss.fff") ?? "never";
        _scanStatus.Text = _scanFailed
            ? $"Scan failed | Last successful scan: {time} | See log"
            : $"Last scan: {time} | Read-only PnP status, not a libusb access test";
    }

    private void Append(string message)
    {
        _history.Enqueue($"[{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz}] {message}");
        while (_history.Count > 1000) _history.Dequeue();
        _log.Lines = _history.ToArray();
        _log.SelectionStart = _log.TextLength;
        _log.ScrollToCaret();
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
            report.AppendLine("WinRain USB Monitor - read-only Windows PnP diagnostics");
            report.AppendLine($"Exported: {DateTimeOffset.Now:O}");
            report.AppendLine($"Last successful scan: {_lastSuccess?.ToString("O") ?? "never"}");
            report.AppendLine($"Snapshot stale: {_scanFailed || !_hasSnapshot}");
            report.AppendLine("All USB VID/PID nodes from last successful snapshot (device instance IDs omitted):");
            foreach (var device in _devices.Values.OrderBy(device => device.Label))
                report.AppendLine($"{device.Label}: {device.State}");
            report.AppendLine();
            report.AppendLine("Recent connection events:");
            foreach (string line in _history) report.AppendLine(line);
            File.WriteAllText(dialog.FileName, report.ToString(), Encoding.UTF8);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Export failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        _closing = true;
        _poll.Stop();
        _debounce.Stop();
        _poll.Dispose();
        _debounce.Dispose();
        base.OnFormClosed(e);
    }
}
