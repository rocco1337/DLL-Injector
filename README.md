# dllinject

A Windows DLL injector written in **C# / .NET 10** — for loading instrumentation,
hooks, and diagnostics into your own processes during development.

Most injectors are C++ and fail silently the moment the bitness doesn't line up.
This one is different in two deliberate ways:

1. **Language** — pure C# over P/Invoke. Readable, memory-managed, no native
   build step, no third-party dependencies.
2. **Architecture safety** — before it touches a target it reads the process
   bitness (`IsWow64Process2`, ARM64-aware) *and* parses the DLL's PE header,
   then refuses any mismatch with a precise error instead of a mystery failure.

## Technique

`OpenProcess` → `VirtualAllocEx` → `WriteProcessMemory` (the DLL path) →
`CreateRemoteThread` at `LoadLibraryW`. The standard, robust method: the Windows
loader runs the DLL's normal initialization (`DllMain`, TLS callbacks, imports)
rather than a hand-rolled manual map. `eject` reverses it with a remote
`FreeLibrary`, so you can iterate on a hook DLL without restarting the target.

## Build

Requires the .NET 10 SDK.

```powershell
# x64 (default — AnyCPU runs as 64-bit on 64-bit Windows). Targets x64 processes.
dotnet build -c Release
# -> bin\Release\net10.0\dllinject.exe

# x86 — required to inject into 32-bit (WOW64) processes.
dotnet build -c Release -p:Platform=x86
# -> bin\x86\Release\net10.0\dllinject.exe
```

> The injector and the target **must** be the same bitness — the remote
> `LoadLibraryW` address is resolved from the injector's own `kernel32`, which
> only matches a target of the same architecture. The tool enforces this; just
> run the matching build. (The x86 build needs the x86 .NET runtime installed.)

## Usage

```
dllinject <command> [options]

Commands
  inject   Load a DLL into a target process.
  eject    Unload a previously injected DLL.
  list     List processes and their architecture (optional name filter).
  info     Show a DLL's architecture and whether it's really a DLL.
  version  Print version and the injector's own architecture.

Target          -p, --pid <id>   |   -n, --name <proc>
DLL             -d, --dll <path>          (name-or-path for eject)
Timeout         -t, --timeout <ms>        (default 10000)
Skip verify         --no-verify
Verbose         -v, --verbose
```

### Examples

```powershell
dllinject list notepad
dllinject info  .\hook.dll
dllinject inject --name notepad --dll .\hook.dll --verbose
dllinject inject --pid 4321 --dll C:\hooks\diag.dll
dllinject eject  --pid 4321 --dll diag.dll
```

After a successful inject the module's base address in the target is printed
(found by enumerating the target's modules — reliable on x64, where the remote
thread's exit code is a truncated handle).

## Making a test payload DLL

The injector needs a **native** DLL (a managed C# class library won't run via
`LoadLibrary`). A minimal C++ payload:

```cpp
// hook.cpp  —  cl /LD /EHsc hook.cpp   (x64 Native Tools prompt)
//          —  for x86: use the x86 Native Tools prompt
#include <windows.h>
BOOL APIENTRY DllMain(HMODULE, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH)
        MessageBoxW(nullptr, L"Injected!", L"hook.dll", MB_OK);
    return TRUE;
}
```

Then:

```powershell
dllinject inject --name notepad --dll .\hook.dll
dllinject eject  --name notepad --dll hook.dll
```

## Notes & limitations

- Injecting into a process at equal-or-higher integrity needs an elevated
  (admin) injector; otherwise `OpenProcess` fails with access denied.
- Protected processes (anti-cheat, PPL, most `svchost`) cannot be opened — `list`
  shows their architecture as `?`.
- This is a development/debugging tool. Only inject into processes you own or are
  authorized to instrument.

## Project layout

| File           | Responsibility                                        |
|----------------|-------------------------------------------------------|
| `Program.cs`   | CLI parsing, command dispatch, console output         |
| `Injector.cs`  | Inject / eject / module enumeration core              |
| `Pe.cs`        | PE-header reader + architecture helpers               |
| `Native.cs`    | P/Invoke declarations (no logic)                      |
