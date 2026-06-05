using System.ComponentModel;
using System.Runtime.InteropServices;

namespace DllInject;

/// <summary>The architecture-relevant facts about a PE image.</summary>
internal readonly record struct PeInfo(ushort Machine, bool IsDll);

/// <summary>
/// Minimal PE-header reader plus the architecture helpers the injector relies on
/// to refuse mismatched injections.
/// </summary>
internal static class Pe
{
    private const ushort DOS_MAGIC = 0x5A4D;       // "MZ"
    private const uint   PE_SIGNATURE = 0x0000_4550; // "PE\0\0"
    private const ushort IMAGE_FILE_DLL = 0x2000;

    /// <summary>Reads just enough of a PE file to learn its machine + DLL flag.</summary>
    public static PeInfo Read(string path)
    {
        using var fs = File.OpenRead(path);
        using var br = new BinaryReader(fs);

        if (br.ReadUInt16() != DOS_MAGIC)
            throw new BadImageFormatException($"'{path}' is not a PE file (missing MZ signature).");

        fs.Seek(0x3C, SeekOrigin.Begin);          // e_lfanew
        int peOffset = br.ReadInt32();

        fs.Seek(peOffset, SeekOrigin.Begin);
        if (br.ReadUInt32() != PE_SIGNATURE)
            throw new BadImageFormatException($"'{path}' is not a PE file (missing PE signature).");

        // IMAGE_FILE_HEADER starts here.
        ushort machine = br.ReadUInt16();         // offset 0
        fs.Seek(peOffset + 4 + 18, SeekOrigin.Begin); // Characteristics @ file-header+18
        ushort characteristics = br.ReadUInt16();

        return new PeInfo(machine, (characteristics & IMAGE_FILE_DLL) != 0);
    }

    /// <summary>The machine the injector process itself is running as.</summary>
    public static ushort SelfMachine => RuntimeInformation.ProcessArchitecture switch
    {
        Architecture.X86   => Native.IMAGE_FILE_MACHINE_I386,
        Architecture.X64   => Native.IMAGE_FILE_MACHINE_AMD64,
        Architecture.Arm64 => Native.IMAGE_FILE_MACHINE_ARM64,
        _                  => Native.IMAGE_FILE_MACHINE_UNKNOWN,
    };

    /// <summary>The machine a target process is actually executing as.</summary>
    public static ushort GetProcessMachine(IntPtr hProcess)
    {
        if (!Native.IsWow64Process2(hProcess, out ushort processMachine, out ushort nativeMachine))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "IsWow64Process2 failed.");

        return processMachine == Native.IMAGE_FILE_MACHINE_UNKNOWN ? nativeMachine : processMachine;
    }

    public static string ArchName(ushort machine) => machine switch
    {
        Native.IMAGE_FILE_MACHINE_I386    => "x86",
        Native.IMAGE_FILE_MACHINE_AMD64   => "x64",
        Native.IMAGE_FILE_MACHINE_ARM64   => "ARM64",
        Native.IMAGE_FILE_MACHINE_UNKNOWN => "unknown",
        _                                 => $"0x{machine:X4}",
    };
}
