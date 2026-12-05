using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace WinRain.UsbMonitor;

internal sealed record UsbDevice(
    string InstanceId, string Vid, string Pid, string Name,
    string DriverService, string DeviceClass, string Status, uint? ProblemCode)
{
    internal bool IsApple => Vid.Equals("05AC", StringComparison.OrdinalIgnoreCase);
    internal string Kind => InstanceId.Contains("&MI_", StringComparison.OrdinalIgnoreCase)
        ? "Interface" : "Device";
    internal string Label => $"{Vid}:{Pid} [{Kind}] {Name}";
    internal string State => $"{Status}; driver={DriverService}; class={DeviceClass}; problem={ProblemCode?.ToString() ?? "unknown"}";
}

internal static class UsbChanges
{
    // Compare PnP instance identities, not VID/PID (several devices can share them).
    // Instance IDs are not included in the exported diagnostics.
    internal static IEnumerable<string> Compare(
        IReadOnlyDictionary<string, UsbDevice> previous,
        IReadOnlyDictionary<string, UsbDevice> current)
    {
        foreach (var (key, device) in previous.OrderBy(pair => pair.Key))
            if (!current.ContainsKey(key))
                yield return $"REMOVED {device.Label}";

        foreach (var (key, device) in current.OrderBy(pair => pair.Key))
        {
            if (!previous.TryGetValue(key, out var old))
                yield return $"ARRIVED {device.Label}: {device.State}";
            else if (old != device)
                yield return $"CHANGED {device.Label}: {device.State}";
        }
    }
}

internal static class UsbInventory
{
    private const uint DigcfPresent = 0x2;
    private const uint DigcfAllClasses = 0x4;
    private const uint SpdrpDeviceDesc = 0;
    private const uint SpdrpService = 4;
    private const uint SpdrpClass = 7;
    private const uint SpdrpFriendlyName = 12;
    private const int ErrorInvalidData = 13;
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorNoMoreItems = 259;
    private const int ErrorNotFound = 1168;
    private const uint DnStarted = 0x8;
    private const uint DnHasProblem = 0x400;

    private static readonly Regex VidPid = new(
        @"^USB\\VID_([0-9A-F]{4})&PID_([0-9A-F]{4})",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // Read-only: present USB PnP devnodes, including composite interfaces.
    // No device handles, transfers, configuration changes or driver installation.
    internal static Dictionary<string, UsbDevice> Read()
    {
        var result = new Dictionary<string, UsbDevice>(StringComparer.OrdinalIgnoreCase);
        IntPtr set = SetupDiGetClassDevsW(IntPtr.Zero, "USB", IntPtr.Zero,
            DigcfPresent | DigcfAllClasses);
        if (set == new IntPtr(-1))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "USB enumeration failed");

        try
        {
            for (uint index = 0; ; index++)
            {
                var data = new SpDevinfoData { Size = (uint)Marshal.SizeOf<SpDevinfoData>() };
                if (!SetupDiEnumDeviceInfo(set, index, ref data))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ErrorNoMoreItems)
                        break;
                    throw new Win32Exception(error, "USB device enumeration interrupted");
                }

                string id = ReadInstanceId(set, ref data);
                var match = VidPid.Match(id);
                if (!match.Success)
                    continue;

                string name = ReadProperty(set, ref data, SpdrpFriendlyName)
                    ?? ReadProperty(set, ref data, SpdrpDeviceDesc) ?? "(unnamed)";
                string service = ReadProperty(set, ref data, SpdrpService) ?? "(none reported)";
                string deviceClass = ReadProperty(set, ref data, SpdrpClass) ?? "(unknown)";
                uint cr = CM_Get_DevNode_Status(out uint flags, out uint problem, data.DevInst, 0);
                string status = cr != 0 ? $"Unavailable (CM 0x{cr:X})"
                    : (flags & DnHasProblem) != 0 ? "Problem"
                    : (flags & DnStarted) != 0 ? "Started" : "Not started";

                result[id] = new UsbDevice(
                    id, match.Groups[1].Value.ToUpperInvariant(), match.Groups[2].Value.ToUpperInvariant(),
                    name, service, deviceClass, status, cr == 0 ? problem : null);
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(set);
        }

        return result;
    }

    private static string ReadInstanceId(IntPtr set, ref SpDevinfoData data)
    {
        var buffer = new StringBuilder(512);
        if (SetupDiGetDeviceInstanceIdW(set, ref data, buffer, (uint)buffer.Capacity, out uint required))
            return buffer.ToString();
        int error = Marshal.GetLastWin32Error();
        if (error == ErrorInsufficientBuffer && required > 0 && required <= 65536)
        {
            buffer = new StringBuilder((int)required);
            if (SetupDiGetDeviceInstanceIdW(set, ref data, buffer, required, out _))
                return buffer.ToString();
            error = Marshal.GetLastWin32Error();
        }
        throw new Win32Exception(error, "USB instance ID unavailable");
    }

    private static string? ReadProperty(IntPtr set, ref SpDevinfoData data, uint property)
    {
        byte[] buffer = new byte[512];
        bool ok = SetupDiGetDeviceRegistryPropertyW(set, ref data, property, out _,
            buffer, (uint)buffer.Length, out uint required);
        if (!ok)
        {
            int error = Marshal.GetLastWin32Error();
            if (error == ErrorInvalidData || error == ErrorNotFound)
                return null;
            if (error != ErrorInsufficientBuffer || required == 0 || required > 65536)
                throw new Win32Exception(error, "USB property unavailable");
            buffer = new byte[(int)required];
            ok = SetupDiGetDeviceRegistryPropertyW(set, ref data, property, out _,
                buffer, (uint)buffer.Length, out required);
            if (!ok)
            {
                error = Marshal.GetLastWin32Error();
                if (error == ErrorInvalidData || error == ErrorNotFound)
                    return null;
                throw new Win32Exception(error, "USB property changed during enumeration");
            }
        }

        int length = Math.Min(buffer.Length, (int)required);
        string value = Encoding.Unicode.GetString(buffer, 0, length).TrimEnd('\0');
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SpDevinfoData
    {
        public uint Size;
        public Guid ClassGuid;
        public uint DevInst;
        public UIntPtr Reserved;
    }

    [DllImport("setupapi.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SetupDiGetClassDevsW(IntPtr classGuid, string enumerator,
        IntPtr parent, uint flags);

    [DllImport("setupapi.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiEnumDeviceInfo(IntPtr set, uint index, ref SpDevinfoData data);

    [DllImport("setupapi.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDeviceInstanceIdW(IntPtr set, ref SpDevinfoData data,
        [Out] StringBuilder instanceId, uint size, out uint required);

    [DllImport("setupapi.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDeviceRegistryPropertyW(IntPtr set, ref SpDevinfoData data,
        uint property, out uint type, [Out] byte[] buffer, uint size, out uint required);

    [DllImport("setupapi.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);

    [DllImport("cfgmgr32.dll", ExactSpelling = true)]
    private static extern uint CM_Get_DevNode_Status(out uint status, out uint problem,
        uint devInst, uint flags);
}
