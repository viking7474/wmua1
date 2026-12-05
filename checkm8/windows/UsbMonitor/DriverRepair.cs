using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;

namespace WinRain.UsbMonitor;

internal sealed record DriverBindingAssessment(
    bool HasTarget, bool Ready, string Summary, IReadOnlyList<string> Details);

internal sealed record ElevatedActionResult(int ExitCode, string Status)
{
    internal bool Success => ExitCode == 0;
}

internal static class DriverRepair
{
    private const string ResourcePrefix = "WinRain.DriverBundle/";
    private const string ExpectedCertificateThumbprint = "F30612598EF2DF08196272F101AB786519C1A267";
    private const uint InstallFlagForce = 0x00000001;
    private const uint InstallFlagNonInteractive = 0x00000004;

    private static readonly string[] TargetPids = { "1227", "1338", "4141" };
    private static readonly IReadOnlyDictionary<string, string> ExpectedBundleSha256 =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["libusbK/amd64/libusb0.dll"] = "4F18B5D2C28AA66B648C8683C6D09B52B92CBBEE85984BBEFAD5F38A64BC2A14",
            ["libusbK/amd64/libusb0.sys"] = "8058F2AFE6EF96A7D2DED432997FD8655970C9EA75A938EE4557D6A2CB4CC989",
            ["libusbK/amd64/libusb0_x86.dll"] = "5E84D13636FBCE7869CDDC8B20C7D83FA0063E98C319E8E5AB751EDC9EE1DA76",
            ["libusbK/amd64/libusbK.dll"] = "0690CD87D0069EDAC3A867E0B51F379AFA77159EDA3B45CD02740FC6AFB546D8",
            ["libusbK/amd64/libusbK.sys"] = "1DF66FF22E2EAEC27180756D90926CA5B07E8BCF6B0E4E3C56471E63A3A05FA6",
            ["libusbK/amd64/libusbK_x86.dll"] = "E908FB5501D74F810948CACBE476658479F19F4D2AFF14F9044F18981BE9C6FC",
            ["libusbK/amd64/WdfCoInstaller01011.dll"] = "F6FB39A8578F19616570D5A3DC7212C84A9DA232B30A03376BBF08F4264FEDF2",
            ["libusbK/amd64/winusbcoinstaller2.dll"] = "981A17EFFDDBC20377512DDAEC9F22C2B7067E17A3E2A8CCF82BB7BB7B2420B6",
            ["libusbK/winra1n_mobile_device.cat"] = "BFCD997D76BB4D3525F1759A6DA77EFCF6DD42E786B3EC9D24F4C0D9A522B823",
            ["libusbK/winra1n_mobile_device.inf"] = "CEB4850E4AF62E7402EB351433C59B56516EF79E08162378B10DA7A520D46E5F",
            ["libusbK/x86/libusb0.dll"] = "5E84D13636FBCE7869CDDC8B20C7D83FA0063E98C319E8E5AB751EDC9EE1DA76",
            ["libusbK/x86/libusb0.sys"] = "AA7D75A4D01B405AAB7C848674BBED392B64C6E374E20FD72ADC3C96294E2F00",
            ["libusbK/x86/libusb0_x86.dll"] = "00CACA07869B19D10B370552AC7CC2F6F2EE246FC15DB11650F6CD3F4EF9B666",
            ["libusbK/x86/libusbK.dll"] = "E908FB5501D74F810948CACBE476658479F19F4D2AFF14F9044F18981BE9C6FC",
            ["libusbK/x86/libusbK.sys"] = "6265AE9AE5C49F515613F0B749AD8390A1B34CA326203318BFFEB6C2C281D2D0",
            ["libusbK/x86/WdfCoInstaller01011.dll"] = "C7649879A10C9332FC0F9744C7E3224647AEE9E7E62C7E21CF9E987462E3DD06",
            ["libusbK/x86/winusbcoinstaller2.dll"] = "EBE3B7708DD974EE87EFED3113028D266AF87CA8DBAE77C47C6F7612824D3D6C",
            ["trust/winra1n_mobile_device.cer"] = "7D49951590F38241D7A87A57B030AF2B19C56CEF8899BE4885F0029713C13F2B"
        };
    private static readonly string[] RequiredBundleFiles =
    {
        "libusbK/winra1n_mobile_device.inf",
        "libusbK/winra1n_mobile_device.cat",
        "libusbK/amd64/libusbK.sys",
        "libusbK/amd64/libusbK.dll",
        "libusbK/amd64/libusbK_x86.dll",
        "libusbK/amd64/libusb0.sys",
        "libusbK/amd64/libusb0.dll",
        "libusbK/amd64/libusb0_x86.dll",
        "libusbK/amd64/WdfCoInstaller01011.dll",
        "libusbK/amd64/winusbcoinstaller2.dll",
        "libusbK/x86/libusbK.sys",
        "libusbK/x86/libusbK.dll",
        "libusbK/x86/libusb0.sys",
        "libusbK/x86/libusb0.dll",
        "libusbK/x86/libusb0_x86.dll",
        "libusbK/x86/WdfCoInstaller01011.dll",
        "libusbK/x86/winusbcoinstaller2.dll",
        "trust/winra1n_mobile_device.cer"
    };

    internal static bool IsTarget(UsbDevice device) =>
        device.RequiresLibusbK && TargetPids.Contains(device.Pid, StringComparer.OrdinalIgnoreCase);

    internal static bool IsLibusbK(UsbDevice device) => device.ReportsLibusbK;

    internal static DriverBindingAssessment Assess(IEnumerable<UsbObservation> observations)
    {
        var targets = observations.Where(item => IsTarget(item.Device)).OrderBy(item => item.Tag).ToArray();
        if (targets.Length == 0)
            return new DriverBindingAssessment(false, false,
                "No present DFU/PongoOS target (05AC:1227/1338/4141).",
                Array.Empty<string>());

        var details = targets.Select(item =>
        {
            var d = item.Device;
            string binding = IsLibusbK(d) ? "OK libusbK" : "WRONG driver";
            return $"{item.Tag} {d.Vid}:{d.Pid} {d.Mode}: {binding}; service={d.DriverService}; "
                + $"inf={d.Metadata?.Inf ?? "unknown"}; provider={d.Metadata?.Provider ?? "unknown"}; "
                + $"class={d.DeviceClass}; status={d.Status}";
        }).ToArray();
        bool ready = targets.All(item => IsLibusbK(item.Device) && item.Device.Status == "Started");
        return new DriverBindingAssessment(true, ready,
            ready
                ? $"Driver preflight READY: {targets.Length} target node(s) report libusbK and Started."
                : "Driver preflight BLOCKED: at least one present target is not Started with libusbK.",
            details);
    }

    internal static bool TryHandleHelperArgs(string[] args, out int exitCode)
    {
        exitCode = 0;
        bool repair = args.Contains("--driver-repair-helper", StringComparer.Ordinal);
        bool watch = args.Contains("--driver-watch-helper", StringComparer.Ordinal);
        if (!repair && !watch) return false;

        int parentPid = ParseParentPid(args);
        exitCode = RunElevatedHelper(watch, parentPid);
        return true;
    }

    internal static void BundleSelfTest()
    {
        var resources = GetBundleResources();
        foreach (string required in RequiredBundleFiles)
        {
            if (!resources.ContainsKey(required))
                throw new InvalidOperationException("Driver bundle resource missing: " + required);
            if (!ExpectedBundleSha256.TryGetValue(required, out string? expectedHash))
                throw new InvalidOperationException("Driver bundle hash manifest missing: " + required);
            using Stream file = OpenBundleResource(required);
            string actualHash = Convert.ToHexString(SHA256.HashData(file));
            if (!actualHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Embedded driver resource hash mismatch: " + required);
        }

        if (resources.Count != RequiredBundleFiles.Length)
            throw new InvalidOperationException($"Unexpected embedded driver resource count: {resources.Count}.");

        using Stream certStream = OpenBundleResource("trust/winra1n_mobile_device.cer");
        using var memory = new MemoryStream();
        certStream.CopyTo(memory);
        using var cert = new X509Certificate2(memory.ToArray());
        if (!cert.Thumbprint.Equals(ExpectedCertificateThumbprint, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Unexpected embedded driver certificate thumbprint.");
        if (!cert.Subject.Contains("libusbK", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Unexpected embedded driver certificate subject.");
        if (DateTime.Now < cert.NotBefore || DateTime.Now > cert.NotAfter)
            throw new InvalidOperationException($"Embedded driver certificate is outside its validity window ({cert.NotBefore:d} - {cert.NotAfter:d}).");
    }

    internal static async Task<ElevatedActionResult> RunRepairElevatedAsync(int parentPid)
    {
        PrepareHelperFiles(parentPid);
        using Process process = StartElevated("--driver-repair-helper", parentPid);
        await process.WaitForExitAsync();
        return new ElevatedActionResult(process.ExitCode, ReadStatus(parentPid));
    }

    internal static Process StartWatcherElevated(int parentPid)
    {
        PrepareHelperFiles(parentPid);
        return StartElevated("--driver-watch-helper", parentPid);
    }

    internal static void SignalWatcherStop(int parentPid)
    {
        Directory.CreateDirectory(GetUserStateDirectory());
        File.WriteAllText(GetStopPath(parentPid), DateTimeOffset.Now.ToString("O"), Encoding.UTF8);
    }

    internal static string ReadStatus(int parentPid)
    {
        try
        {
            string path = GetStatusPath(parentPid);
            return File.Exists(path) ? File.ReadAllText(path, Encoding.UTF8).Trim() : "No helper status yet.";
        }
        catch (Exception ex)
        {
            return $"Could not read helper status: {ex.GetType().Name} (0x{ex.HResult:X8})";
        }
    }

    private static Process StartElevated(string mode, int parentPid)
    {
        string exe = Environment.ProcessPath
            ?? throw new InvalidOperationException("Current executable path is unavailable.");
        var start = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = true,
            Verb = "runas",
            Arguments = $"{mode} --parent-pid {parentPid}"
        };
        return Process.Start(start) ?? throw new InvalidOperationException("Could not start elevated helper.");
    }

    private static void PrepareHelperFiles(int parentPid)
    {
        Directory.CreateDirectory(GetUserStateDirectory());
        TryDelete(GetStatusPath(parentPid));
        TryDelete(GetStopPath(parentPid));
    }

    private static int RunElevatedHelper(bool watch, int parentPid)
    {
        if (parentPid <= 0) return 2;
        try
        {
            if (!IsAdministrator())
            {
                WriteStatus(parentPid, "BLOCKED: helper is not elevated.");
                return 5;
            }

            BundleSelfTest();
            WriteStatus(parentPid, "Preparing embedded libusbK driver bundle...");
            string bundleRoot = ExtractBundle();
            string infPath = Path.Combine(bundleRoot, "libusbK", "winra1n_mobile_device.inf");
            string certPath = Path.Combine(bundleRoot, "trust", "winra1n_mobile_device.cer");

            InstallCertificate(certPath);
            WriteStatus(parentPid, "Driver certificate trusted. Installing signed libusbK package...");
            RunPnPUtil(infPath);
            WriteStatus(parentPid, "Driver package installed. Repairing present DFU/PongoOS bindings...");
            RepairPresentTargets(infPath, parentPid);

            if (!watch)
            {
                WriteStatus(parentPid, "SUCCESS: package installed and all present target bindings repaired/verified.");
                return 0;
            }

            WriteStatus(parentPid, "WATCHING: auto-bind active for 05AC:1227/1338/4141. Close USB Monitor or press Stop watcher to end.");
            var lastForce = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);
            while (ParentExists(parentPid) && !File.Exists(GetStopPath(parentPid)))
            {
                Dictionary<string, UsbDevice> snapshot;
                try { snapshot = UsbInventory.Read(); }
                catch
                {
                    Thread.Sleep(300);
                    continue;
                }

                foreach (UsbDevice device in snapshot.Values.Where(IsTarget))
                {
                    if (IsLibusbK(device)) continue;
                    string hardwareId = $"USB\\VID_05AC&PID_{device.Pid}";
                    DateTimeOffset now = DateTimeOffset.Now;
                    if (lastForce.TryGetValue(hardwareId, out DateTimeOffset previous)
                        && now - previous < TimeSpan.FromSeconds(2))
                        continue;

                    lastForce[hardwareId] = now;
                    WriteStatus(parentPid,
                        $"WATCHER REPAIR: {device.Vid}:{device.Pid} had service={device.DriverService}, "
                        + $"inf={device.Metadata?.Inf ?? "unknown"}, provider={device.Metadata?.Provider ?? "unknown"}; forcing libusbK...");
                    ForceBind(hardwareId, infPath);
                }
                Thread.Sleep(250);
            }

            WriteStatus(parentPid, "STOPPED: auto-bind watcher ended.");
            TryDelete(GetStopPath(parentPid));
            return 0;
        }
        catch (Exception ex)
        {
            WriteStatus(parentPid, $"FAILED: {ex.Message} [{ex.GetType().Name} 0x{ex.HResult:X8}]");
            return 1;
        }
    }

    private static void RepairPresentTargets(string infPath, int parentPid)
    {
        Dictionary<string, UsbDevice> snapshot = UsbInventory.Read();
        var targets = snapshot.Values.Where(IsTarget).ToArray();
        if (targets.Length == 0)
        {
            WriteStatus(parentPid, "Driver package installed; no DFU/PongoOS target is currently present.");
            return;
        }

        foreach (UsbDevice device in targets)
        {
            if (IsLibusbK(device))
                continue;
            string hardwareId = $"USB\\VID_05AC&PID_{device.Pid}";
            WriteStatus(parentPid,
                $"Repairing {device.Vid}:{device.Pid}: service={device.DriverService}; "
                + $"inf={device.Metadata?.Inf ?? "unknown"}; provider={device.Metadata?.Provider ?? "unknown"}.");
            ForceBind(hardwareId, infPath);
        }

        var deadline = DateTime.UtcNow.AddSeconds(6);
        while (DateTime.UtcNow < deadline)
        {
            Thread.Sleep(300);
            try
            {
                snapshot = UsbInventory.Read();
                targets = snapshot.Values.Where(IsTarget).ToArray();
                if (targets.Length > 0 && targets.All(IsLibusbK))
                    return;
            }
            catch { }
        }

        snapshot = UsbInventory.Read();
        targets = snapshot.Values.Where(IsTarget).ToArray();
        var wrong = targets.Where(device => !IsLibusbK(device)).ToArray();
        if (wrong.Length > 0)
        {
            string detail = string.Join("; ", wrong.Select(device =>
                $"{device.Vid}:{device.Pid} service={device.DriverService} inf={device.Metadata?.Inf ?? "unknown"} "
                + $"provider={device.Metadata?.Provider ?? "unknown"}"));
            throw new InvalidOperationException("Force-bind finished but target still does not report libusbK: " + detail);
        }
    }

    private static string ExtractBundle()
    {
        string root = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "WinRain", "DriverBundle", "libusbK-winra1n-1.0.0.0");
        Directory.CreateDirectory(root);

        foreach (var pair in GetBundleResources())
        {
            string destination = Path.GetFullPath(Path.Combine(root,
                pair.Key.Replace('/', Path.DirectorySeparatorChar)));
            string expectedRoot = Path.GetFullPath(root) + Path.DirectorySeparatorChar;
            if (!destination.StartsWith(expectedRoot, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Unsafe embedded driver path.");

            Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
            using Stream input = OpenBundleResource(pair.Key);
            using var output = new FileStream(destination, FileMode.Create, FileAccess.Write, FileShare.None);
            input.CopyTo(output);
        }
        return root;
    }

    private static Dictionary<string, string> GetBundleResources()
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string original in Assembly.GetExecutingAssembly().GetManifestResourceNames())
        {
            string normalized = original.Replace('\\', '/');
            int index = normalized.IndexOf(ResourcePrefix, StringComparison.Ordinal);
            if (index < 0) continue;
            string relative = normalized[(index + ResourcePrefix.Length)..].TrimStart('/');
            if (relative.Length == 0 || relative.Contains("..", StringComparison.Ordinal))
                continue;
            result[relative] = original;
        }
        return result;
    }

    private static Stream OpenBundleResource(string relative)
    {
        var resources = GetBundleResources();
        if (!resources.TryGetValue(relative, out string? resourceName))
            throw new FileNotFoundException("Embedded driver resource is missing.", relative);
        return Assembly.GetExecutingAssembly().GetManifestResourceStream(resourceName)
            ?? throw new FileNotFoundException("Embedded driver stream is unavailable.", relative);
    }

    private static void InstallCertificate(string certPath)
    {
        using var cert = new X509Certificate2(certPath);
        if (!cert.Thumbprint.Equals(ExpectedCertificateThumbprint, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Driver certificate thumbprint mismatch.");
        if (DateTime.Now < cert.NotBefore || DateTime.Now > cert.NotAfter)
            throw new InvalidOperationException($"Driver certificate is outside its validity window ({cert.NotBefore:d} - {cert.NotAfter:d}).");

        AddCertificate(StoreName.Root, cert);
        AddCertificate(StoreName.TrustedPublisher, cert);
    }

    private static void AddCertificate(StoreName storeName, X509Certificate2 cert)
    {
        using var store = new X509Store(storeName, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        var existing = store.Certificates.Find(X509FindType.FindByThumbprint, cert.Thumbprint, validOnly: false);
        if (existing.Count == 0) store.Add(cert);
    }

    private static void RunPnPUtil(string infPath)
    {
        var start = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "pnputil.exe"),
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        start.ArgumentList.Add("/add-driver");
        start.ArgumentList.Add(infPath);
        start.ArgumentList.Add("/install");

        using Process process = Process.Start(start)
            ?? throw new InvalidOperationException("Could not start pnputil.");
        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0)
        {
            string detail = string.Join(" ", (stdout + " " + stderr)
                .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
                .Take(3));
            throw new InvalidOperationException($"pnputil failed with exit code {process.ExitCode}: {detail}");
        }
    }

    private static void ForceBind(string hardwareId, string infPath)
    {
        bool ok = UpdateDriverForPlugAndPlayDevicesW(
            IntPtr.Zero, hardwareId, infPath,
            InstallFlagForce | InstallFlagNonInteractive, out bool rebootRequired);
        if (!ok)
            throw new Win32Exception(Marshal.GetLastWin32Error(),
                "Windows refused the forced driver update for " + hardwareId);
        if (rebootRequired)
            throw new InvalidOperationException("Windows reports that a reboot is required to finish the driver update.");
    }

    private static bool IsAdministrator()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static bool ParentExists(int parentPid)
    {
        try
        {
            using Process process = Process.GetProcessById(parentPid);
            return !process.HasExited;
        }
        catch { return false; }
    }

    private static int ParseParentPid(string[] args)
    {
        for (int i = 0; i + 1 < args.Length; i++)
            if (args[i].Equals("--parent-pid", StringComparison.Ordinal)
                && int.TryParse(args[i + 1], out int pid))
                return pid;
        return 0;
    }

    private static string GetUserStateDirectory() =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WinRain", "UsbMonitor");

    private static string GetStatusPath(int parentPid) =>
        Path.Combine(GetUserStateDirectory(), $"driver-helper-{parentPid}.status.txt");

    private static string GetStopPath(int parentPid) =>
        Path.Combine(GetUserStateDirectory(), $"driver-helper-{parentPid}.stop");

    private static void WriteStatus(int parentPid, string message)
    {
        try
        {
            Directory.CreateDirectory(GetUserStateDirectory());
            File.WriteAllText(GetStatusPath(parentPid),
                $"[{DateTimeOffset.Now:O}] {message}{Environment.NewLine}", Encoding.UTF8);
        }
        catch { }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); }
        catch { }
    }

    [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UpdateDriverForPlugAndPlayDevicesW(
        IntPtr hwndParent, string hardwareId, string fullInfPath, uint installFlags,
        [MarshalAs(UnmanagedType.Bool)] out bool rebootRequired);
}
