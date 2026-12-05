using System.Globalization;
using System.Text;

namespace WinRain.UsbMonitor;

internal sealed record UsbObservation(UsbDevice Device, string Tag, DateTimeOffset FirstSeen);

internal sealed class UsbTracker
{
    private readonly Dictionary<string, string> _tags = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, UsbDevice> _lastObserved = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, UsbObservation> _current = new(StringComparer.OrdinalIgnoreCase);

    internal IReadOnlyCollection<UsbObservation> Current => _current.Values;
    internal bool HasSnapshot { get; private set; }
    internal string AppleModes => DescribeAppleModes(_current.Values.Select(item => item.Device));

    internal IReadOnlyList<string> Apply(
        IReadOnlyDictionary<string, UsbDevice> devices, DateTimeOffset observedAt, bool scanGap)
    {
        var messages = new List<string>();
        var next = new Dictionary<string, UsbObservation>(StringComparer.OrdinalIgnoreCase);
        foreach (var (key, old) in _current.OrderBy(pair => pair.Key))
        {
            if (!devices.ContainsKey(key))
                messages.Add($"REMOVED {old.Tag} {old.Device.Label}"
                    + (scanGap ? " (observed after scan gap)" : ""));
        }

        foreach (var (key, device) in devices.OrderBy(pair => pair.Key))
        {
            if (!_tags.TryGetValue(key, out string? tag))
            {
                tag = $"N{_tags.Count + 1:D3}";
                _tags[key] = tag;
            }
            bool existed = _current.TryGetValue(key, out var old);
            var item = new UsbObservation(device, tag, existed && !scanGap ? old!.FirstSeen : observedAt);
            next[key] = item;
            if (!existed)
            {
                string action = !HasSnapshot ? "BASELINE" : "ARRIVED";
                messages.Add($"{action} {tag} {device.Label}: {device.State}"
                    + (scanGap ? " (observed after scan gap)" : ""));
            }
            else if (old!.Device != device)
                messages.Add($"CHANGED {tag} {device.Label}: {old.Device.State} -> {device.State}");

            if (_lastObserved.TryGetValue(key, out var previous))
            {
                var differences = DriverDiff.Compare(previous, device);
                if (differences.Count > 0)
                    messages.Add($"DRIVER OBSERVATION {tag} {device.Vid}:{device.Pid}"
                        + (!existed ? " (same PnP instance reappeared)" : "")
                        + (scanGap ? " (scan gap)" : "")
                        + ": " + string.Join("; ", differences));
            }
            _lastObserved[key] = device;
        }

        string before = AppleModes;
        string after = DescribeAppleModes(next.Values.Select(item => item.Device));
        if (!HasSnapshot || before != after)
            messages.Add(!HasSnapshot
                ? $"APPLE MODES (initial snapshot): {after}"
                : $"APPLE MODES (observed set): {before} -> {after}"
                  + (scanGap ? " (scan gap)" : ""));
        if (scanGap && HasSnapshot)
            messages.Add("Observation start times reset: continuity across the failed scan is unknown.");
        _current = next;
        HasSnapshot = true;
        return messages;
    }

    private static string DescribeAppleModes(IEnumerable<UsbDevice> devices)
    {
        var modes = devices.Where(device => device.IsApple)
            .Select(device => $"{device.Mode} ({device.Vid}:{device.Pid})")
            .Distinct(StringComparer.Ordinal).OrderBy(mode => mode, StringComparer.Ordinal).ToArray();
        return modes.Length == 0 ? "None observed" : string.Join(", ", modes);
    }
}

internal sealed record TimelineEntry(DateTimeOffset? Time, string Source, string Message)
{
    internal string Format()
    {
        string timestamp = Time is { } value
            ? value.ToString(Source == "CLI" ? "yyyy-MM-dd HH:mm:ss zzz" : "yyyy-MM-dd HH:mm:ss.fff zzz",
                CultureInfo.InvariantCulture)
            : "time unknown";
        return $"[{timestamp}] [{Source}] {Message}";
    }
}

internal static class Timeline
{
    internal static IEnumerable<string> Format(
        IEnumerable<TimelineEntry> monitor, IEnumerable<TimelineEntry> imported)
    {
        // Stable sort for equal timestamps. CLI timestamps have only second precision.
        var all = monitor.Concat(imported).ToArray();
        var untimed = all.Where(item => !item.Time.HasValue).ToArray();
        if (untimed.Length != 0)
        {
            yield return "--- Records without reliable timestamps (not placed in timeline) ---";
            foreach (var entry in untimed) yield return entry.Format();
            yield return "";
            yield return "--- Chronological timeline ---";
        }
        foreach (var entry in all.Where(item => item.Time.HasValue).OrderBy(item => item.Time))
            yield return entry.Format();
    }
}

internal sealed record CliImport(
    DateOnly FirstDate, string TimeZone, IReadOnlyList<TimelineEntry> Entries,
    int TotalLines, int UntimedLines, int InferredMidnights, int BackwardClockChanges, bool PartialLine)
{
    internal string Summary => $"{FirstDate:yyyy-MM-dd} local ({TimeZone}); "
        + $"{Entries.Count}/{TotalLines} lines retained; {UntimedLines} undated; "
        + $"{InferredMidnights} inferred midnight(s); {BackwardClockChanges} backward clock change(s)"
        + (PartialLine ? "; trailing incomplete line omitted" : "");
}

internal static class CliLogReader
{
    internal const int MaxBytes = 8 * 1024 * 1024;
    internal const int MaxLines = 1500;

    internal static CliImport Read(string path, DateOnly firstDate, TimeZoneInfo zone)
    {
        // A bounded snapshot; do not lock a running application or tail indefinitely.
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        long length = file.Length;
        if (length > MaxBytes)
            throw new IOException("Log exceeds 8 MiB. Select a smaller saved copy with a known first timestamp date.");
        var bytes = new byte[(int)length];
        file.ReadExactly(bytes);
        return Parse(Encoding.UTF8.GetString(bytes), firstDate, zone);
    }

    internal static CliImport Parse(string text, DateOnly firstDate, TimeZoneInfo zone)
    {
        bool partial = text.Length > 0 && !text.EndsWith('\n');
        if (partial)
        {
            int lastNewline = text.LastIndexOf('\n');
            text = lastNewline < 0 ? "" : text[..(lastNewline + 1)];
        }

        using var reader = new StringReader(text.TrimStart('\uFEFF'));
        var entries = new Queue<TimelineEntry>();
        var date = firstDate;
        TimeOnly? previous = null;
        int total = 0, untimed = 0, rollovers = 0, backwards = 0;
        bool clockUncertain = false;
        while (reader.ReadLine() is { } line)
        {
            total++;
            DateTimeOffset? stamp = null;
            if (line.Length >= 10 && line[0] == '[' && line[9] == ']'
                && TimeOnly.TryParseExact(line.Substring(1, 8), "HH:mm:ss",
                    CultureInfo.InvariantCulture, DateTimeStyles.None, out TimeOnly clock))
            {
                if (previous is { } last && clock < last)
                {
                    if (last.ToTimeSpan() - clock.ToTimeSpan() > TimeSpan.FromHours(12))
                    {
                        date = date.AddDays(1);
                        rollovers++;
                    }
                    else
                    {
                        backwards++;
                        // Cannot safely order subsequent lines after a clock adjustment.
                        clockUncertain = true;
                    }
                }
                previous = clock;
                var local = date.ToDateTime(clock, DateTimeKind.Unspecified);
                if (!clockUncertain && !zone.IsInvalidTime(local) && !zone.IsAmbiguousTime(local))
                    stamp = new DateTimeOffset(local, zone.GetUtcOffset(local));
            }

            if (!stamp.HasValue) untimed++;
            // Keep the original line for inspection; do not manufacture timestamps.
            entries.Enqueue(new TimelineEntry(stamp, "CLI", line));
            if (entries.Count > MaxLines) entries.Dequeue();
        }

        return new CliImport(firstDate, zone.Id, entries.ToArray(), total, untimed, rollovers, backwards, partial);
    }
}
