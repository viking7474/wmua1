using System.Drawing;
using System.Text;

namespace WinRain.UsbMonitor;

internal sealed class DriverDiagnosticsPanel : UserControl
{
    private readonly Label _activeStatus = LabelFor("Waiting for first USB snapshot...");
    private readonly Label _historyStatus = LabelFor("Waiting for SetupAPI log read...");
    private readonly Label _snapshotStatus = LabelFor("Capture two successful snapshots to compare their observed node properties.");
    private readonly CheckBox _appleOnly = new() { Text = "Apple devices only", Checked = true, AutoSize = true };
    private readonly CheckBox _appleHistoryOnly = new() { Text = "Apple sections only", Checked = true, AutoSize = true };
    private readonly DataGridView _active = GridFor("Node ID", "VID:PID", "Mode", "Driver service", "Active INF",
        "Provider", "Version", "Driver date (UTC)", "PnP status", "Problem");
    private readonly DataGridView _candidates = GridFor("Status", "INF", "Version / date", "Configuration", "Rank", "Signer score");
    private readonly ListBox _sections = new() { Dock = DockStyle.Fill, HorizontalScrollbar = true, IntegralHeight = false };
    private readonly Button _reload = new() { Text = "Refresh SetupAPI", AutoSize = true };
    private readonly Button _captureA = new() { Text = "Capture snapshot A", AutoSize = true, Enabled = false };
    private readonly Button _captureB = new() { Text = "Capture snapshot B", AutoSize = true, Enabled = false };
    private readonly Button _clear = new() { Text = "Clear A/B", AutoSize = true };
    private readonly TextBox _comparison = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, WordWrap = false,
        ScrollBars = ScrollBars.Both, Font = new Font("Consolas", 10F)
    };
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 10000 };
    private DriverSnapshot? _current, _a, _b;
    private SetupApiHistory? _history;
    private DateTimeOffset? _historyReadAt;
    private string? _historyError;
    private bool _stale = true, _reading, _stopped;
    private DriverInstallSection[] _visibleSections = Array.Empty<DriverInstallSection>();

    internal DriverDiagnosticsPanel()
    {
        Dock = DockStyle.Fill;
        var tabs = new TabControl { Dock = DockStyle.Fill };
        var activePage = new TabPage("Active drivers");
        var activeLayout = Layout(3);
        activeLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        activeLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        activeLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        activeLayout.Controls.Add(_activeStatus, 0, 0);
        activeLayout.Controls.Add(_appleOnly, 0, 1);
        activeLayout.Controls.Add(_active, 0, 2);
        activePage.Controls.Add(activeLayout);

        var historyPage = new TabPage("SetupAPI history");
        var historyLayout = Layout(5);
        historyLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        historyLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        historyLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 38));
        historyLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        historyLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 62));
        historyLayout.Controls.Add(LabelFor("Historical candidate ranking from completed device-install sections. "
            + "Not a live ranking or proof of the current binding. Lower numeric rank is preferred."), 0, 0);
        var historyActions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        historyActions.Controls.AddRange(new Control[] { _reload, _appleHistoryOnly });
        historyLayout.Controls.Add(historyActions, 0, 1);
        historyLayout.Controls.Add(_sections, 0, 2);
        historyLayout.Controls.Add(_historyStatus, 0, 3);
        historyLayout.Controls.Add(_candidates, 0, 4);
        historyPage.Controls.Add(historyLayout);

        var comparisonPage = new TabPage("Compare snapshots");
        var comparisonLayout = Layout(3);
        comparisonLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        comparisonLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        comparisonLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        var compareActions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        compareActions.Controls.AddRange(new Control[] { _captureA, _captureB, _clear });
        comparisonLayout.Controls.Add(compareActions, 0, 0);
        comparisonLayout.Controls.Add(_snapshotStatus, 0, 1);
        comparisonLayout.Controls.Add(_comparison, 0, 2);
        comparisonPage.Controls.Add(comparisonLayout);

        tabs.TabPages.AddRange(new[] { activePage, historyPage, comparisonPage });
        Controls.Add(tabs);
        _appleOnly.CheckedChanged += (_, _) => RenderActive();
        _appleHistoryOnly.CheckedChanged += (_, _) => RenderHistory();
        _sections.SelectedIndexChanged += (_, _) => RenderCandidates();
        _reload.Click += async (_, _) => await RefreshHistoryAsync();
        _timer.Tick += async (_, _) => await RefreshHistoryAsync();
        _captureA.Click += (_, _) => Capture(true);
        _captureB.Click += (_, _) => Capture(false);
        _clear.Click += (_, _) => { _a = null; _b = null; RenderComparison(); };
    }

    private static Label LabelFor(string text) => new() { Text = text, Dock = DockStyle.Fill, AutoSize = true };

    private static TableLayoutPanel Layout(int rows)
    {
        var panel = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = rows, ColumnCount = 1, Padding = new Padding(10) };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        return panel;
    }

    private static DataGridView GridFor(params string[] columns)
    {
        var grid = new DataGridView
        {
            Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false,
            AllowUserToDeleteRows = false, RowHeadersVisible = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect, MultiSelect = false,
            BackgroundColor = SystemColors.Window, AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill
        };
        foreach (string column in columns)
        {
            int index = grid.Columns.Add(column, column);
            grid.Columns[index].MinimumWidth = 85;
            grid.Columns[index].SortMode = DataGridViewColumnSortMode.NotSortable;
        }
        return grid;
    }

    internal async void Start()
    {
        if (_stopped) return;
        _timer.Start();
        await RefreshHistoryAsync();
    }

    internal void Stop()
    {
        if (_stopped) return;
        _stopped = true;
        _timer.Stop();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Stop();
            _timer.Dispose();
        }
        base.Dispose(disposing);
    }

    internal void UpdateSnapshot(IReadOnlyCollection<UsbObservation> nodes, DateTimeOffset? scanTime, bool stale)
    {
        var items = nodes.OrderBy(item => item.Tag).ToArray();
        bool changed = _current == null || !_current.Nodes.SequenceEqual(items);
        _current = scanTime.HasValue ? new DriverSnapshot(scanTime.Value, items) : null;
        _stale = stale || !scanTime.HasValue;
        _captureA.Enabled = _captureB.Enabled = !_stale;
        _activeStatus.Text = _current == null
            ? "No successful scan yet."
            : $"Observed at {_current.ScanTime:HH:mm:ss.fff} | "
              + (_stale ? "STALE (last successful snapshot)" : "Current PnP properties")
              + " | Unknown means the property was unavailable. Signature details are historical on the SetupAPI tab.";
        if (changed) RenderActive();
    }

    private void RenderActive()
    {
        string? selected = _active.CurrentRow?.Tag as string;
        _active.Rows.Clear();
        if (_current == null) return;
        foreach (var item in _current.Nodes.Where(item => !_appleOnly.Checked || item.Device.IsApple))
        {
            var d = item.Device;
            int index = _active.Rows.Add(item.Tag, $"{d.Vid}:{d.Pid}", d.Mode, d.DriverService,
                d.Metadata?.Inf ?? "unknown", d.Metadata?.Provider ?? "unknown", d.Metadata?.Version ?? "unknown",
                d.Metadata?.Date ?? "unknown", d.Status, d.ProblemCode?.ToString() ?? "?");
            var row = _active.Rows[index];
            row.Tag = item.Tag;
            if (item.Tag == selected) _active.CurrentCell = row.Cells[0];
        }
    }

    private async Task RefreshHistoryAsync()
    {
        if (_stopped || _reading) return;
        _reading = true;
        _reload.Enabled = false;
        try
        {
            string path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "INF", "setupapi.dev.log");
            var history = await Task.Run(() => SetupApiHistoryReader.Read(path, TimeZoneInfo.Local));
            if (_stopped || IsDisposed) return;
            bool changed = _history == null || _history.Summary != history.Summary
                || !HistoryLines(_history).SequenceEqual(HistoryLines(history));
            _history = history;
            _historyReadAt = DateTimeOffset.Now;
            _historyError = null;
            if (changed) RenderHistory();
            _historyStatus.Text = $"{history.Summary} | Read {_historyReadAt:HH:mm:ss} | Refresh every 10s";
        }
        catch (Exception ex)
        {
            if (_stopped || IsDisposed) return;
            // Avoid including filesystem paths or raw log data in reports.
            _historyError = ex.GetType().Name + $" (0x{ex.HResult:X8})";
            _historyStatus.Text = $"SetupAPI read failed: {_historyError} | "
                + (_history == null ? "No successful read." : "STALE: previous history retained.");
        }
        finally
        {
            _reading = false;
            if (!_stopped && !IsDisposed) _reload.Enabled = true;
        }
    }

    private static IEnumerable<string> HistoryLines(SetupApiHistory history)
    {
        foreach (var section in history.Sections)
        {
            yield return section.Summary;
            foreach (var candidate in section.Candidates) yield return candidate.Describe();
        }
    }

    private void RenderHistory()
    {
        string? selected = _sections.SelectedItem as string;
        _visibleSections = (_history?.Sections ?? Array.Empty<DriverInstallSection>())
            .Where(section => !_appleHistoryOnly.Checked || section.IsApple).Reverse().ToArray();
        _sections.BeginUpdate();
        try
        {
            _sections.Items.Clear();
            foreach (var section in _visibleSections) _sections.Items.Add(section.Summary);
            int index = selected == null ? -1 : _sections.Items.IndexOf(selected);
            if (_sections.Items.Count > 0) _sections.SelectedIndex = index >= 0 ? index : 0;
        }
        finally { _sections.EndUpdate(); }
        RenderCandidates();
    }

    private void RenderCandidates()
    {
        _candidates.Rows.Clear();
        int index = _sections.SelectedIndex;
        if (index < 0 || index >= _visibleSections.Length) return;
        foreach (var item in _visibleSections[index].Candidates)
        {
            int row = _candidates.Rows.Add(item.Status, item.Inf, item.Version, item.Configuration, item.Rank, item.Signer);
            if (item.Status.Split('|', StringSplitOptions.TrimEntries).Contains("Selected", StringComparer.OrdinalIgnoreCase))
                _candidates.Rows[row].DefaultCellStyle.ForeColor = Color.DarkGreen;
        }
    }

    private void Capture(bool a)
    {
        if (_current == null || _stale) return;
        if (a) _a = _current; else _b = _current;
        RenderComparison();
    }

    private void RenderComparison()
    {
        _snapshotStatus.Text = $"A: {_a?.ScanTime.ToString("O") ?? "not captured"} | "
            + $"B: {_b?.ScanTime.ToString("O") ?? "not captured"} | all USB nodes, even if filtered";
        _comparison.Lines = _a == null || _b == null
            ? new[] { "Capture A and B at two different observed states. Stale snapshots cannot be captured." }
            : DriverSnapshot.Compare(_a, _b).ToArray();
    }

    internal void AppendReport(StringBuilder report)
    {
        report.AppendLine();
        report.AppendLine("--- Driver diagnostics (read-only) ---");
        report.AppendLine("Active driver properties are included in the USB snapshot above.");
        report.AppendLine("Historical SetupAPI candidates (not a current ranking):");
        report.AppendLine($"Last history read: {_historyReadAt?.ToString("O") ?? "never"}");
        if (_historyError != null) report.AppendLine($"History stale or unavailable: {_historyError}");
        if (_history != null)
        {
            report.AppendLine(_history.Summary);
            foreach (var line in HistoryLines(_history)) report.AppendLine(line);
        }
        else report.AppendLine("No successful history read.");
        AppendSnapshot("A", _a);
        AppendSnapshot("B", _b);
        if (_a != null && _b != null)
        {
            report.AppendLine("Snapshot comparison:");
            foreach (string line in DriverSnapshot.Compare(_a, _b)) report.AppendLine(line);
        }

        void AppendSnapshot(string label, DriverSnapshot? snapshot)
        {
            report.AppendLine($"Snapshot {label}: {snapshot?.ScanTime.ToString("O") ?? "not captured"}");
            if (snapshot == null) return;
            foreach (var item in snapshot.Nodes)
                report.AppendLine($"{item.Tag} {item.Device.Label}: {item.Device.State}");
        }
    }
}
