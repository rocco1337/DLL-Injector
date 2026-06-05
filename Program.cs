using System.ComponentModel;
using System.Diagnostics;

namespace DllInject;

internal static class Program
{
    private const int DefaultTimeoutMs = 10_000;

    private static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0)
                return Help();

            string cmd = args[0].ToLowerInvariant();
            string[] rest = args[1..];
            return cmd switch
            {
                "inject"               => CmdInject(rest),
                "eject"                => CmdEject(rest),
                "list" or "ls"         => CmdList(rest),
                "info"                 => CmdInfo(rest),
                "help" or "-h" or "--help" => Help(),
                "version" or "--version"   => Version(),
                _                      => Fail($"unknown command '{cmd}'. Run 'dllinject help'."),
            };
        }
        catch (Win32Exception ex)
        {
            return Fail($"{ex.Message} (Win32 error {ex.NativeErrorCode}).");
        }
        catch (Exception ex)
        {
            return Fail(ex.Message);
        }
    }

    // ---- commands -----------------------------------------------------------

    private static int CmdInject(string[] args)
    {
        var a = new ArgSet(args, booleans: ["verbose", "no-verify"]);
        bool verbose = a.Has("verbose");

        string dll = ResolveDllPath(a.Require("dll", "--dll <path>"));
        int pid = ResolvePid(a);
        int timeout = a.GetInt("timeout") ?? DefaultTimeoutMs;
        bool verify = !a.Has("no-verify");

        InjectResult r = Injector.Inject(pid, dll, timeout, verify, Trace(verbose));

        Ok($"injected '{Path.GetFileName(dll)}' into PID {pid}.");
        if (r.BaseAddress != IntPtr.Zero)
            Console.WriteLine($"       module base: 0x{r.BaseAddress.ToInt64():X}");
        return 0;
    }

    private static int CmdEject(string[] args)
    {
        var a = new ArgSet(args, booleans: ["verbose"]);
        bool verbose = a.Has("verbose");

        string dll = a.Require("dll", "--dll <name-or-path>");
        int pid = ResolvePid(a);
        int timeout = a.GetInt("timeout") ?? DefaultTimeoutMs;

        Injector.Eject(pid, dll, timeout, Trace(verbose));
        Ok($"ejected '{Path.GetFileName(dll)}' from PID {pid}.");
        return 0;
    }

    private static int CmdList(string[] args)
    {
        string? filter = args.FirstOrDefault(x => !x.StartsWith('-'));

        Console.WriteLine($"{"PID",8}  {"Arch",-6}  Name");
        Console.WriteLine(new string('-', 44));

        foreach (Process p in Process.GetProcesses()
                     .OrderBy(p => p.ProcessName, StringComparer.OrdinalIgnoreCase))
        {
            if (filter is not null && !p.ProcessName.Contains(filter, StringComparison.OrdinalIgnoreCase))
                continue;

            Console.WriteLine($"{p.Id,8}  {ProcessArch(p.Id),-6}  {p.ProcessName}");
        }
        return 0;
    }

    private static int CmdInfo(string[] args)
    {
        string? dllArg = null;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] is "-d" or "--dll" && i + 1 < args.Length) dllArg = args[++i];
            else if (!args[i].StartsWith('-')) dllArg = args[i];
        }
        if (dllArg is null)
            throw new ArgumentException("usage: dllinject info <path-to-dll>");

        string dll = ResolveDllPath(dllArg);
        PeInfo pe = Pe.Read(dll);
        Console.WriteLine($"File : {dll}");
        Console.WriteLine($"Arch : {Pe.ArchName(pe.Machine)}  (machine 0x{pe.Machine:X4})");
        Console.WriteLine($"Type : {(pe.IsDll ? "DLL" : "not a DLL — IMAGE_FILE_DLL flag is unset")}");
        return 0;
    }

    // ---- helpers ------------------------------------------------------------

    private static string ResolveDllPath(string arg)
    {
        string full = Path.GetFullPath(arg);
        if (!File.Exists(full))
            throw new FileNotFoundException($"file not found: {full}");
        return full;
    }

    private static int ResolvePid(ArgSet a)
    {
        if (a.GetInt("pid") is int pid)
            return pid;

        if (a.Get("name") is string name)
        {
            string baseName = name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name[..^4] : name;
            Process[] procs = Process.GetProcessesByName(baseName);
            if (procs.Length == 0)
                throw new ArgumentException($"no running process named '{name}'.");
            if (procs.Length > 1)
                throw new ArgumentException(
                    $"{procs.Length} processes named '{name}' ({string.Join(", ", procs.Select(p => p.Id))}). " +
                    "Use --pid to choose one.");
            return procs[0].Id;
        }

        throw new ArgumentException("specify a target with --pid <id> or --name <process>.");
    }

    private static string ProcessArch(int pid)
    {
        IntPtr h = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, (uint)pid);
        if (h == IntPtr.Zero)
            return "?";
        try { return Pe.ArchName(Pe.GetProcessMachine(h)); }
        catch { return "?"; }
        finally { Native.CloseHandle(h); }
    }

    private static Action<string> Trace(bool verbose) => s =>
    {
        if (s.StartsWith("warning", StringComparison.OrdinalIgnoreCase)) Warn(s);
        else if (verbose) Console.WriteLine($"       · {s}");
    };

    // ---- output -------------------------------------------------------------

    private static int Ok(string m)   { WriteTag(ConsoleColor.Green,  "[ok] ", Console.Out); Console.WriteLine(m); return 0; }
    private static void Warn(string m){ WriteTag(ConsoleColor.Yellow, "[warn] ", Console.Out); Console.WriteLine(m[(m.IndexOf(':') + 1)..].Trim()); }
    private static int Fail(string m) { WriteTag(ConsoleColor.Red,    "[error] ", Console.Error); Console.Error.WriteLine(m); return 1; }

    private static void WriteTag(ConsoleColor color, string tag, TextWriter w)
    {
        bool colorize = w == Console.Out ? !Console.IsOutputRedirected : !Console.IsErrorRedirected;
        if (colorize)
        {
            ConsoleColor prev = Console.ForegroundColor;
            Console.ForegroundColor = color;
            w.Write(tag);
            Console.ForegroundColor = prev;
        }
        else
        {
            w.Write(tag);
        }
    }

    private static int Version()
    {
        Console.WriteLine($"dllinject 1.0.0  ({Pe.ArchName(Pe.SelfMachine)} build, .NET {Environment.Version})");
        return 0;
    }

    private static int Help()
    {
        Console.WriteLine(
            """
            dllinject — a Windows DLL injector (C# / .NET), with strict architecture checks.

            USAGE
              dllinject <command> [options]

            COMMANDS
              inject   Load a DLL into a target process (CreateRemoteThread + LoadLibraryW).
              eject    Unload a previously injected DLL (remote FreeLibrary).
              list     List processes and their architecture. Optional name filter.
              info     Show a DLL's architecture and whether it's a real DLL.
              version  Print the version and the injector's own architecture.
              help     Show this text.

            TARGET (inject / eject)
              -p, --pid <id>        Target process id.
              -n, --name <proc>     Target by image name (e.g. notepad or notepad.exe).

            OPTIONS
              -d, --dll <path>      DLL to inject; name-or-path for eject.
              -t, --timeout <ms>    Remote-thread wait timeout (default 10000).
                  --no-verify       Skip post-inject module verification.
              -v, --verbose         Print each step.

            EXAMPLES
              dllinject list notepad
              dllinject info  .\hook.dll
              dllinject inject --name notepad --dll .\hook.dll --verbose
              dllinject inject --pid 4321 --dll C:\hooks\diag.dll
              dllinject eject  --pid 4321 --dll diag.dll

            NOTE
              The injector and the target must be the same bitness. AnyCPU runs as
              64-bit on 64-bit Windows; build with -p:Platform=x86 for 32-bit targets.
            """);
        return 0;
    }
}

/// <summary>Tiny flag parser: supports `--flag value`, `-f value`, and boolean flags.</summary>
internal sealed class ArgSet
{
    private readonly Dictionary<string, string?> _values = new(StringComparer.OrdinalIgnoreCase);

    public ArgSet(string[] args, string[] booleans)
    {
        var boolSet = new HashSet<string>(booleans, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < args.Length; i++)
        {
            string raw = args[i];
            if (!raw.StartsWith('-'))
                throw new ArgumentException($"unexpected argument '{raw}'.");

            string key = Normalize(raw);
            if (boolSet.Contains(key))
            {
                _values[key] = "true";
            }
            else
            {
                if (i + 1 >= args.Length)
                    throw new ArgumentException($"flag '{raw}' expects a value.");
                _values[key] = args[++i];
            }
        }
    }

    private static string Normalize(string raw) => raw.TrimStart('-').ToLowerInvariant() switch
    {
        "p" or "pid"     => "pid",
        "n" or "name"    => "name",
        "d" or "dll"     => "dll",
        "t" or "timeout" => "timeout",
        "v" or "verbose" => "verbose",
        var other        => other,
    };

    public bool Has(string key) => _values.ContainsKey(key);

    public string? Get(string key) => _values.TryGetValue(key, out string? v) ? v : null;

    public string Require(string key, string usage) =>
        Get(key) ?? throw new ArgumentException($"missing required option: {usage}");

    public int? GetInt(string key)
    {
        if (Get(key) is not string s) return null;
        if (!int.TryParse(s, out int v))
            throw new ArgumentException($"--{key} must be an integer, got '{s}'.");
        return v;
    }
}
