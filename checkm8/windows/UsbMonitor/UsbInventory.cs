using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace WinRain.UsbMonitor;

internal sealed record UsbDevice(
    string InstanceId, string Vid, string Pid, string Name,
    string DriverService, string DeviceClass, string Status, uint? ProblemCode,
    DriverMetadata? Metadata = null)
{
    internal bool IsApple => Vid.Equals("05AC", StringComparison.OrdinalIgnoreCase);
    internal string Kind => InstanceId.Contains("&MI_", StringComparison.OrdinalIgnoreCase)
        ? "Interface" : "Device";
    // Labels are based on observed USB IDs, not on a raw device interrogation.
    internal string Mode => !IsApple ? "Other USB" : Pid switch
    {
        "1227" => "DFU",
        "1281" => "Recovery",
        "4141" => "PongoOS",
        _ => "Apple USB (unclassified)"
    };
    internal bool RequiresLibusbK => IsApple && Kind == "Device" && Pid is "1227" or "1338" or "4141";
    internal bool ReportsLibusbK => DriverService.Equals("libusbK", StringComparison.OrdinalIgnoreCase)
        || (Metadata?.Provider?.Contains("libusbK", StringComparison.OrdinalIgnoreCase) ?? false)
        || DeviceClass.Contains("libusbK", StringComparison.OrdinalIgnoreCase);
    internal string Label => $"{Vid}:{Pid} [{Mode}; {Kind}] {Name}";
    internal string Warning => Status switch
    {
        "Problem" => $"Windows PnP problem {ProblemCode?.ToString() ?? "unknown"}",
        "Not started" => "PnP node not started",
        "Started" when ProblemCode is > 0 => $"PnP problem {ProblemCode}",
        "Started" when RequiresLibusbK && !ReportsLibusbK =>
            $"Target mode requires libusbK; active service={DriverService}, inf={Metadata?.Inf ?? "unknown"}",
        "Started" when DriverService == "(none reported)" => "No driver service reported",
        "Started" => "",
        _ => "PnP status unavailable"
    };
    internal string State => $"{Status}; driver={DriverService}; class={DeviceClass}; problem={ProblemCode?.ToString() ?? "unknown"}"
        + (Metadata == null ? "" : $"; {Metadata.Summary}")
        + (Warning.Length > 0 ? $"; warning={Warning}" : "");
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
    private const uint DevpropTypeString = 0x12;
    private const uint DevpropTypeFiletime = 0x10;
    private static readonly Guid DriverPropertySet = new("a8b865dd-2e3d-4094-ad97-e593a70c75d6");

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
                    name, service, deviceClass, status, cr == 0 ? problem : null,
                    ReadDriverMetadata(set, ref data));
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

    // Optional metadata is read from the current devnode. Failure to retrieve
    // a property (including a disconnect race) is "unknown", not an unplug.
    private static DriverMetadata ReadDriverMetadata(IntPtr set, ref SpDevinfoData data)
    {
        string? inf = ReadDriverString(set, ref data, 5);       // DEVPKEY_Device_DriverInfPath
        string? provider = ReadDriverString(set, ref data, 9);  // DEVPKEY_Device_DriverProvider
        string? version = ReadDriverString(set, ref data, 3);   // DEVPKEY_Device_DriverVersion
        var dateBytes = ReadDriverProperty(set, ref data, 2, DevpropTypeFiletime);
        string? date = null;
        if (dateBytes is { Length: 8 })
        {
            try { date = DateTime.FromFileTimeUtc(BitConverter.ToInt64(dateBytes)).ToString("yyyy-MM-dd"); }
            catch (ArgumentOutOfRangeException) { }
        }
        return new DriverMetadata(inf, provider, version, date);
    }

    private static string? ReadDriverString(IntPtr set, ref SpDevinfoData data, uint pid)
    {
        byte[]? bytes = ReadDriverProperty(set, ref data, pid, DevpropTypeString);
        if (bytes == null || bytes.Length % 2 != 0) return null;
        string value = Encoding.Unicode.GetString(bytes).TrimEnd('\0');
        return string.IsNullOrWhiteSpace(value) ? null : value;
    }

    private static byte[]? ReadDriverProperty(IntPtr set, ref SpDevinfoData data, uint pid, uint expectedType)
    {
        var key = new Devpropkey { FormatId = DriverPropertySet, PropertyId = pid };
        byte[] buffer = new byte[512];
        bool ok = SetupDiGetDevicePropertyW(set, ref data, ref key, out uint type,
            buffer, (uint)buffer.Length, out uint required, 0);
        if (!ok)
        {
            if (Marshal.GetLastWin32Error() != ErrorInsufficientBuffer || required == 0 || required > 65536)
                return null;
            buffer = new byte[(int)required];
            ok = SetupDiGetDevicePropertyW(set, ref data, ref key, out type,
                buffer, (uint)buffer.Length, out required, 0);
        }
        return ok && type == expectedType && required > 0 && required <= (uint)buffer.Length
            ? buffer[..(int)required] : null;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Devpropkey
    {
        public Guid FormatId;
        public uint PropertyId;
    }

    [DllImport("setupapi.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetupDiGetDevicePropertyW(IntPtr set, ref SpDevinfoData data,
        ref Devpropkey key, out uint propertyType, [Out] byte[] buffer, uint size,
        out uint required, uint flags);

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
