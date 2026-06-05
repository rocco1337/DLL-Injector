using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace DllInject;

internal readonly record struct InjectResult(IntPtr BaseAddress);

internal readonly record struct LoadedModule(IntPtr BaseAddress, string Path);

/// <summary>
/// The classic, reliable CreateRemoteThread + LoadLibraryW technique — chosen for
/// dev tooling because the loader runs the DLL's normal initialization (DllMain,
/// TLS, imports) instead of hand-rolling a mapper. The "different" part is up
/// front: every architecture mismatch is caught before we touch the target.
/// </summary>
internal static class Injector
{
    public static InjectResult Inject(int pid, string dllPath, int timeoutMs, bool verify, Action<string>? trace = null)
    {
        PeInfo pe = Pe.Read(dllPath);
        if (!pe.IsDll)
            trace?.Invoke($"warning: '{Path.GetFileName(dllPath)}' has no IMAGE_FILE_DLL flag — LoadLibrary may reject it.");

        IntPtr hProc = OpenTarget(pid);
        try
        {
            GuardArchitecture(hProc, pid, dllPath, pe, trace);

            IntPtr loadLibrary = ResolveKernelExport("LoadLibraryW");

            byte[] buffer = Encoding.Unicode.GetBytes(dllPath + '\0');
            IntPtr remote = Native.VirtualAllocEx(hProc, IntPtr.Zero, (UIntPtr)buffer.Length,
                Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_READWRITE);
            if (remote == IntPtr.Zero)
                throw Win32("VirtualAllocEx failed");
            trace?.Invoke($"allocated {buffer.Length} bytes in target at 0x{remote.ToInt64():X}.");

            try
            {
                if (!Native.WriteProcessMemory(hProc, remote, buffer, (UIntPtr)buffer.Length, out _))
                    throw Win32("WriteProcessMemory failed");

                RunRemoteThread(hProc, loadLibrary, remote, timeoutMs, "LoadLibraryW", trace,
                    // On x64 the thread exit code is a truncated HMODULE, so it is only a
                    // reliable failure signal on x86. Module verification (below) is the
                    // authoritative success check.
                    failOnZeroExit: Pe.GetProcessMachine(hProc) == Native.IMAGE_FILE_MACHINE_I386);
            }
            finally
            {
                Native.VirtualFreeEx(hProc, remote, UIntPtr.Zero, Native.MEM_RELEASE);
            }

            IntPtr baseAddr = IntPtr.Zero;
            if (verify)
            {
                LoadedModule? mod = FindModule(pid, dllPath);
                if (mod is null)
                    throw new InvalidOperationException(
                        "Injection thread completed but the module is not loaded — LoadLibrary returned NULL " +
                        "(missing dependency, or DllMain returned FALSE).");
                baseAddr = mod.Value.BaseAddress;
            }
            return new InjectResult(baseAddr);
        }
        finally
        {
            Native.CloseHandle(hProc);
        }
    }

    public static void Eject(int pid, string dllQuery, int timeoutMs, Action<string>? trace = null)
    {
        IntPtr hProc = OpenTarget(pid);
        try
        {
            // FreeLibrary's address must be valid in the target, so the same
            // bitness rule that inject enforces applies here too.
            ushort targetMachine = Pe.GetProcessMachine(hProc);
            RequireSameBitness(targetMachine);

            LoadedModule? mod = FindModule(pid, dllQuery);
            if (mod is null)
                throw new InvalidOperationException($"Module '{dllQuery}' is not loaded in PID {pid}.");
            trace?.Invoke($"found '{Path.GetFileName(mod.Value.Path)}' at 0x{mod.Value.BaseAddress.ToInt64():X}.");

            IntPtr freeLibrary = ResolveKernelExport("FreeLibrary");
            RunRemoteThread(hProc, freeLibrary, mod.Value.BaseAddress, timeoutMs, "FreeLibrary", trace,
                failOnZeroExit: true); // FreeLibrary returns BOOL; 0 == failure on every arch.

            if (FindModule(pid, dllQuery) is not null)
                trace?.Invoke("note: module still present — its reference count was > 1. Run eject again to decrement further.");
        }
        finally
        {
            Native.CloseHandle(hProc);
        }
    }

    /// <summary>Enumerates the modules loaded in a process (for `list`/verification).</summary>
    public static IEnumerable<LoadedModule> EnumerateModules(int pid)
    {
        IntPtr snap = Native.CreateToolhelp32Snapshot(
            Native.TH32CS_SNAPMODULE | Native.TH32CS_SNAPMODULE32, (uint)pid);
        if (snap == Native.INVALID_HANDLE_VALUE)
            throw Win32($"CreateToolhelp32Snapshot(PID {pid}) failed");

        try
        {
            var me = new Native.MODULEENTRY32W { dwSize = (uint)Marshal.SizeOf<Native.MODULEENTRY32W>() };
            if (!Native.Module32FirstW(snap, ref me))
                yield break;
            do
            {
                yield return new LoadedModule(me.modBaseAddr, me.szExePath);
            }
            while (Native.Module32NextW(snap, ref me));
        }
        finally
        {
            Native.CloseHandle(snap);
        }
    }

    // ---- internals ----------------------------------------------------------

    private static IntPtr OpenTarget(int pid)
    {
        IntPtr hProc = Native.OpenProcess(Native.INJECT_ACCESS, false, (uint)pid);
        if (hProc == IntPtr.Zero)
        {
            var err = new Win32Exception(Marshal.GetLastWin32Error());
            throw new InvalidOperationException(
                $"OpenProcess(PID {pid}) failed: {err.Message} " +
                "(the process may not exist, be protected, or require an elevated/admin injector).", err);
        }
        return hProc;
    }

    private static void GuardArchitecture(IntPtr hProc, int pid, string dllPath, PeInfo pe, Action<string>? trace)
    {
        ushort targetMachine = Pe.GetProcessMachine(hProc);
        trace?.Invoke($"target PID {pid} is {Pe.ArchName(targetMachine)}; injector is {Pe.ArchName(Pe.SelfMachine)}; " +
                      $"'{Path.GetFileName(dllPath)}' is {Pe.ArchName(pe.Machine)}.");

        RequireSameBitness(targetMachine);

        if (pe.Machine != targetMachine)
            throw new InvalidOperationException(
                $"DLL architecture mismatch: '{Path.GetFileName(dllPath)}' is {Pe.ArchName(pe.Machine)} " +
                $"but PID {pid} is {Pe.ArchName(targetMachine)}. Rebuild the DLL for {Pe.ArchName(targetMachine)}.");
    }

    private static void RequireSameBitness(ushort targetMachine)
    {
        if (Pe.SelfMachine != targetMachine)
            throw new InvalidOperationException(
                $"Injector/target bitness mismatch: target is {Pe.ArchName(targetMachine)} but this injector is " +
                $"{Pe.ArchName(Pe.SelfMachine)}. Run the {Pe.ArchName(targetMachine)} build of dllinject (see README).");
    }

    private static IntPtr ResolveKernelExport(string name)
    {
        // kernel32 loads at the same base in every process of the same bitness,
        // so an address resolved here is valid in the (same-bitness) target.
        IntPtr k32 = Native.GetModuleHandleA("kernel32.dll");
        if (k32 == IntPtr.Zero)
            throw Win32("GetModuleHandle(kernel32.dll) failed");
        IntPtr fn = Native.GetProcAddress(k32, name);
        if (fn == IntPtr.Zero)
            throw Win32($"GetProcAddress({name}) failed");
        return fn;
    }

    private static void RunRemoteThread(IntPtr hProc, IntPtr start, IntPtr arg, int timeoutMs,
        string what, Action<string>? trace, bool failOnZeroExit)
    {
        IntPtr thread = Native.CreateRemoteThread(hProc, IntPtr.Zero, UIntPtr.Zero, start, arg, 0, out uint tid);
        if (thread == IntPtr.Zero)
            throw Win32($"CreateRemoteThread({what}) failed");
        trace?.Invoke($"remote thread {tid} running {what} at 0x{start.ToInt64():X}.");

        try
        {
            uint wait = Native.WaitForSingleObject(thread, (uint)timeoutMs);
            if (wait == Native.WAIT_TIMEOUT)
                throw new TimeoutException($"Remote {what} did not finish within {timeoutMs} ms.");

            if (Native.GetExitCodeThread(thread, out uint exit) && exit == 0 && failOnZeroExit)
                throw new InvalidOperationException($"Remote {what} returned 0 (failure).");
        }
        finally
        {
            Native.CloseHandle(thread);
        }
    }

    private static LoadedModule? FindModule(int pid, string query)
    {
        string? fullQuery = null;
        try { fullQuery = Path.GetFullPath(query); } catch { /* query was a bare name */ }
        string nameQuery = Path.GetFileName(query);

        foreach (LoadedModule m in EnumerateModules(pid))
        {
            if ((fullQuery is not null && string.Equals(m.Path, fullQuery, StringComparison.OrdinalIgnoreCase)) ||
                string.Equals(Path.GetFileName(m.Path), nameQuery, StringComparison.OrdinalIgnoreCase))
                return m;
        }
        return null;
    }

    private static Win32Exception Win32(string context) =>
        new(Marshal.GetLastWin32Error(), $"{context}: {new Win32Exception(Marshal.GetLastWin32Error()).Message}");
}
