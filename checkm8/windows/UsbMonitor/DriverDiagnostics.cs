using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace WinRain.UsbMonitor;

internal sealed record DriverMetadata(string? Inf, string? Provider, string? Version, string? Date)
{
    internal string Summary => $"inf={Inf ?? "unknown"}; provider={Provider ?? "unknown"}; "
        + $"version={Version ?? "unknown"}; driver date={Date ?? "unknown"}";
}

internal static class DriverDiff
{
    // Only report a concrete change if both values are known.
    internal static IReadOnlyList<string> Compare(UsbDevice before, UsbDevice after)
    {
        var result = new List<string>();
        Add("service", before.DriverService, after.DriverService);
        Add("INF", before.Metadata?.Inf, after.Metadata?.Inf);
        Add("provider", before.Metadata?.Provider, after.Metadata?.Provider);
        Add("version", before.Metadata?.Version, after.Metadata?.Version);
        Add("date", before.Metadata?.Date, after.Metadata?.Date);
        return result;

        void Add(string name, string? a, string? b)
        {
            if (Known(a) && Known(b) && !string.Equals(a, b, StringComparison.OrdinalIgnoreCase))
                result.Add($"{name}: {a} -> {b}");
        }
    }

    private static bool Known(string? value) => !string.IsNullOrWhiteSpace(value)
        && !value.StartsWith("(", StringComparison.Ordinal)
        && !value.Equals("unknown", StringComparison.OrdinalIgnoreCase);
}

internal sealed record DriverSnapshot(DateTimeOffset ScanTime, IReadOnlyList<UsbObservation> Nodes)
{
    internal static IEnumerable<string> Compare(DriverSnapshot a, DriverSnapshot b)
    {
        yield return $"A scan: {a.ScanTime:O} | B scan: {b.ScanTime:O}";
        yield return "Comparison uses session-local PnP node aliases, not physical-device identity.";
        var before = a.Nodes.ToDictionary(item => item.Tag);
        var after = b.Nodes.ToDictionary(item => item.Tag);
        int changes = 0;
        foreach (var tag in before.Keys.Union(after.Keys).OrderBy(tag => tag))
        {
            bool had = before.TryGetValue(tag, out var old);
            bool has = after.TryGetValue(tag, out var current);
            if (!had)
            {
                yield return $"+ {tag} {current!.Device.Label}: {current.Device.State}";
                changes++;
            }
            else if (!has)
            {
                yield return $"- {tag} {old!.Device.Label}: {old.Device.State}";
                changes++;
            }
            else if (old!.Device != current!.Device)
            {
                yield return $"~ {tag} {old.Device.Label}:";
                yield return $"  A: {old.Device.State}";
                yield return $"  B: {current.Device.State}";
                var driverChanges = DriverDiff.Compare(old.Device, current.Device);
                if (driverChanges.Count > 0)
                    yield return "  Driver differences: " + string.Join("; ", driverChanges);
                changes++;
            }
        }
        if (changes == 0) yield return "No differences in observed node properties.";
    }
}

internal sealed record DriverCandidate(
    string Status, string Inf, string Version, string Configuration, string Rank, string Signer)
{
    internal string Describe() => $"{Status} | {Inf} | {Version} | {Configuration} | rank={Rank} | signer={Signer}";
}

internal sealed record DriverInstallSection(
    DateTimeOffset? Time, string LocalTimeText, string HardwareId, string ExitStatus,
    IReadOnlyList<DriverCandidate> Candidates)
{
    internal bool IsApple => HardwareId.StartsWith(@"USB\VID_05AC&", StringComparison.OrdinalIgnoreCase);
    internal string Selected => string.Join(", ", Candidates
        .Where(candidate => candidate.Status.Split('|', StringSplitOptions.TrimEntries)
            .Contains("Selected", StringComparer.OrdinalIgnoreCase))
        .Select(candidate => candidate.Inf).Distinct(StringComparer.OrdinalIgnoreCase));
    internal string Summary => $"{LocalTimeText} | {HardwareId} | {ExitStatus} | selected: "
        + (Selected.Length == 0 ? "not reported" : Selected) + $" | {Candidates.Count} candidate(s)";
}

internal sealed record SetupApiHistory(
    IReadOnlyList<DriverInstallSection> Sections, bool TailOnly, int CompleteSections, string TimeZone)
{
    internal string Summary => $"{Sections.Count}/{CompleteSections} complete USB candidate section(s) retained "
        + $"from {(TailOnly ? "bounded log tail" : "log snapshot")}; local time zone: {TimeZone}";
}

internal static class SetupApiHistoryReader
{
    internal const int MaxBytes = 4 * 1024 * 1024;
    internal const int MaxSections = 100;

    private static readonly Regex Hardware = new(
        @"USB\\VID_[0-9A-F]{4}&PID_[0-9A-F]{4}(?:&REV_[0-9A-F]{4})?(?:&MI_[0-9A-F]{2})?",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex StartTime = new(
        @"^>>>\s*Section start\s+(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?)",
        RegexOptions.CultureInvariant);
    private static readonly Regex Exit = new(
        @"^<<<\s*\[Exit status:\s*([A-Za-z0-9_ .():-]{1,80})\]",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex CandidateField = new(
        @"^utl:\s+(Status|Driver INF|Driver Version|Configuration|Driver Rank|Signer Score)\s+-\s+(.+)$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private static readonly Regex InfName = new(@"^[A-Za-z0-9_.-]{1,100}\.inf\b",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    internal static SetupApiHistory Read(string path, TimeZoneInfo zone)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        long length = stream.Length;
        var prefix = new byte[(int)Math.Min(4, length)];
        stream.ReadExactly(prefix);
        Encoding encoding = Encoding.UTF8;
        bool wide = false;
        if (prefix.Length >= 2 && prefix[0] == 0xff && prefix[1] == 0xfe)
        {
            encoding = Encoding.Unicode; wide = true;
        }
        else if (prefix.Length >= 2 && prefix[0] == 0xfe && prefix[1] == 0xff)
        {
            encoding = Encoding.BigEndianUnicode; wide = true;
        }
        else if (prefix.Length == 4 && prefix[1] == 0 && prefix[3] == 0)
        {
            encoding = Encoding.Unicode; wide = true;
        }
        else if (prefix.Length == 4 && prefix[0] == 0 && prefix[2] == 0)
        {
            encoding = Encoding.BigEndianUnicode; wide = true;
        }

        long offset = Math.Max(0, length - MaxBytes);
        if (wide && offset % 2 != 0) offset++;
        long end = wide ? length - length % 2 : length;
        stream.Position = offset;
        var bytes = new byte[(int)Math.Max(0, end - offset)];
        stream.ReadExactly(bytes);
        string content = encoding.GetString(bytes).TrimStart('\uFEFF');
        if (offset > 0)
        {
            int newline = content.IndexOf('\n');
            content = newline < 0 ? "" : content[(newline + 1)..];
        }
        return Parse(content, zone, offset > 0);
    }

    // Parse only structured, completed device-install sections. Never copy
    // raw log lines, instance strings, serials, ECIDs or full file paths.
    internal static SetupApiHistory Parse(string content, TimeZoneInfo zone, bool tailOnly = false)
    {
        if (content.Length != 0 && !content.EndsWith('\n'))
        {
            int newline = content.LastIndexOf('\n');
            content = newline < 0 ? "" : content[..(newline + 1)];
        }

        using var reader = new StringReader(content);
        var result = new Queue<DriverInstallSection>();
        string? hardware = null;
        string? localTime = null;
        DateTimeOffset? time = null;
        var candidates = new List<DriverCandidate>();
        Dictionary<string, string>? fields = null;
        int total = 0;
        bool ended = false;
        while (reader.ReadLine() is { } raw)
        {
            string line = raw.Trim();
            if (line.StartsWith(">>>", StringComparison.Ordinal) &&
                line.TrimStart('>', ' ').StartsWith("[", StringComparison.Ordinal))
            {
                var match = Hardware.Match(line);
                hardware = line.Contains("[Device Install", StringComparison.OrdinalIgnoreCase) && match.Success
                    ? match.Value.ToUpperInvariant() : null;
                localTime = null;
                time = null;
                candidates = new List<DriverCandidate>();
                fields = null;
                ended = false;
                continue;
            }
            if (hardware == null) continue;
            var start = StartTime.Match(line);
            if (start.Success)
            {
                localTime = start.Groups[1].Value;
                if (DateTime.TryParseExact(localTime, new[] { "yyyy/MM/dd HH:mm:ss", "yyyy/MM/dd HH:mm:ss.FFF" },
                    CultureInfo.InvariantCulture, DateTimeStyles.None, out var parsed))
                {
                    var local = DateTime.SpecifyKind(parsed, DateTimeKind.Unspecified);
                    if (!zone.IsAmbiguousTime(local) && !zone.IsInvalidTime(local))
                        time = new DateTimeOffset(local, zone.GetUtcOffset(local));
                }
                continue;
            }

            if (line.StartsWith("<<<", StringComparison.Ordinal) &&
                line.Contains("Section end", StringComparison.OrdinalIgnoreCase))
                ended = true;

            var exit = Exit.Match(line);
            if (exit.Success)
            {
                FinishCandidate();
                if (ended && localTime != null && candidates.Count > 0)
                {
                    total++;
                    result.Enqueue(new DriverInstallSection(time, localTime, hardware,
                        exit.Groups[1].Value, candidates.ToArray()));
                    if (result.Count > MaxSections) result.Dequeue();
                }
                hardware = null;
                continue;
            }

            if (Regex.IsMatch(line, @"^utl:\s+Driver Node:\s*$", RegexOptions.IgnoreCase))
            {
                FinishCandidate();
                fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                continue;
            }

            var field = CandidateField.Match(line);
            if (fields != null && field.Success)
                fields[field.Groups[1].Value] = field.Groups[2].Value.Trim();
        }
        return new SetupApiHistory(result.ToArray(), tailOnly, total, zone.Id);

        void FinishCandidate()
        {
            if (fields == null || candidates.Count >= 100)
            {
                fields = null;
                return;
            }
            string Value(string name) => fields.TryGetValue(name, out string? value) ? value : "";
            string Safe(string value, string pattern) => Regex.IsMatch(value, pattern,
                RegexOptions.CultureInvariant | RegexOptions.IgnoreCase) ? value : "not reported";
            var inf = InfName.Match(Value("Driver INF"));
            if (inf.Success)
            {
                var config = Hardware.Match(Value("Configuration"));
                candidates.Add(new DriverCandidate(
                    Safe(Value("Status"), @"^[A-Za-z |]{1,80}$"),
                    inf.Value.ToLowerInvariant(),
                    Safe(Value("Driver Version"), @"^[0-9/., -]{1,64}$"),
                    config.Success ? config.Value.ToUpperInvariant() : "not reported",
                    Safe(Value("Driver Rank"), @"^(?:0x)?[0-9a-f]{8}$"),
                    Safe(Value("Signer Score"), @"^[A-Za-z0-9 ()_-]{1,100}$")));
            }
            fields = null;
        }
    }
}
