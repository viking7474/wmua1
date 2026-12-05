namespace WinRain.UsbMonitor;

internal static class DriverDiagnosticsSelfTest
{
    internal static void Run()
    {
        var before = new UsbDevice(@"USB\VID_1234&PID_5678\private-test", "1234", "5678",
            "Test USB device", "service1", "USB", "Started", 0,
            new DriverMetadata("oem1.inf", "Vendor A", "1.0.0.0", "2024-01-01"));
        var after = before with
        {
            DriverService = "service2",
            Metadata = new DriverMetadata("oem2.inf", "Vendor B", "2.0.0.0", "2025-01-01")
        };
        var unknown = before with { Metadata = null, DriverService = "(none reported)" };
        Require(DriverDiff.Compare(before, after).Count == 5, "known driver fields changed");
        Require(DriverDiff.Compare(before, unknown).Count == 0, "unknown is not a driver change");

        var tracker = new UsbTracker();
        var time = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
        tracker.Apply(Snapshot(before), time, false);
        var a = new DriverSnapshot(time, tracker.Current.ToArray());
        tracker.Apply(Snapshot(), time.AddSeconds(1), false);
        var events = tracker.Apply(Snapshot(after), time.AddSeconds(2), false);
        Require(events.Any(line => line.StartsWith("DRIVER OBSERVATION") && line.Contains("oem1.inf -> oem2.inf")),
            "driver difference after reappearance");
        var b = new DriverSnapshot(time.AddSeconds(2), tracker.Current.ToArray());
        var comparison = DriverSnapshot.Compare(a, b).ToArray();
        Require(comparison.Any(line => line.Contains("oem1.inf -> oem2.inf")), "snapshot comparison");
        Require(!comparison.Any(line => line.Contains("private-test")), "snapshot privacy");
        Require(a.Nodes.Single().Device.Metadata?.Inf == "oem1.inf", "captured snapshot immutable");

        string fixture = """
            >>>  [Device Install (Hardware initiated) - USB\VID_1234&PID_5678\PRIVATE-SERIAL]
            >>>  Section start 2026/01/01 12:00:00.255
                 utl:      Driver Node:
                 utl:           Status         - Selected
                 utl:           Driver INF     - oem2.inf (C:\Windows\DriverStore\private\driver.inf)
                 utl:           Driver Version - 01/01/2025,2.0.0.0
                 utl:           Configuration  - USB\VID_1234&PID_5678 [Install]
                 utl:           Driver Rank    - 007F0001
                 utl:           Signer Score   - WHQL (0D000005)
                 utl:      Driver Node:
                 utl:           Status         - Outranked | Installed
                 utl:           Driver INF     - oem1.inf (C:\Windows\DriverStore\private\other.inf)
                 utl:           Driver Version - 01/01/2024,1.0.0.0
                 utl:           Configuration  - USB\VID_1234&PID_5678 [Install]
                 utl:           Driver Rank    - 00FF0001
                 utl:           Signer Score   - Authenticode (0F000000)
            <<<  Section end 2026/01/01 12:00:00.439
            <<<  [Exit status: SUCCESS]
            >>>  [Device Install (Hardware initiated) - USB\VID_1234&PID_5678\UNFINISHED]
            >>>  Section start 2026/01/01 12:00:01.000
                 utl:      Driver Node:
                 utl:           Driver INF     - oem3.inf
            """ + "\n";

        var parsed = SetupApiHistoryReader.Parse(fixture, TimeZoneInfo.Utc);
        Require(parsed.Sections.Count == 1, "complete section only");
        var section = parsed.Sections.Single();
        Require(section.HardwareId == @"USB\VID_1234&PID_5678" &&
            section.Time == time.AddMilliseconds(255), "section identity and date");
        Require(section.Selected == "oem2.inf" && section.Candidates.Count == 2 &&
            section.Candidates[0].Rank == "007F0001" &&
            section.Candidates[0].Signer == "WHQL (0D000005)" &&
            section.Candidates[1].Status == "Outranked | Installed", "candidate parsing");
        Require(!section.Summary.Contains("PRIVATE-SERIAL") &&
            section.Candidates.All(item => !item.Describe().Contains(@"C:\")), "SetupAPI privacy");
        Require(SetupApiHistoryReader.Parse(fixture[..fixture.IndexOf("<<<  Section end", StringComparison.Ordinal)],
            TimeZoneInfo.Utc).Sections.Count == 0, "incomplete log discarded");

        static Dictionary<string, UsbDevice> Snapshot(params UsbDevice[] nodes) =>
            nodes.ToDictionary(node => node.InstanceId, StringComparer.OrdinalIgnoreCase);
    }

    private static void Require(bool condition, string name)
    {
        if (!condition) throw new InvalidOperationException("Driver diagnostics self-test failed: " + name);
    }
}
