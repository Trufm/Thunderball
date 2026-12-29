[CmdletBinding()]
param(
    [switch]$TestMode
)

$ErrorActionPreference = "Stop"

if ([IntPtr]::Size -ne 4) {
    [System.Windows.Forms.MessageBox]::Show(
        "This launcher must run as 32-bit Windows PowerShell. Re-run Inject-PeggleAimProbe.bat.",
        "Wrong Launcher Architecture",
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Error
    ) | Out-Null
    exit 1
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

$source = @"
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class PeggleInjector
{
    const uint PROCESS_VM_OPERATION = 0x0008;
    const uint PROCESS_VM_WRITE = 0x0020;
    const uint PROCESS_VM_READ = 0x0010;
    const uint PROCESS_QUERY_INFORMATION = 0x0400;
    const uint PROCESS_CREATE_THREAD = 0x0002;
    const uint MEM_COMMIT = 0x1000;
    const uint MEM_RESERVE = 0x2000;
    const uint MEM_RELEASE = 0x8000;
    const uint PAGE_READWRITE = 0x04;
    const uint TH32CS_SNAPMODULE = 0x00000008;
    const uint TH32CS_SNAPMODULE32 = 0x00000010;
    const uint WAIT_TIMEOUT = 0x00000102;

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr VirtualAllocEx(IntPtr process, IntPtr address,
        UIntPtr size, uint allocationType, uint protect);

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool VirtualFreeEx(IntPtr process, IntPtr address,
        UIntPtr size, uint freeType);

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool WriteProcessMemory(IntPtr process, IntPtr address,
        byte[] buffer, UIntPtr size, out UIntPtr written);

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool ReadProcessMemory(IntPtr process, IntPtr address,
        byte[] buffer, UIntPtr size, out UIntPtr read);

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr CreateRemoteThread(IntPtr process, IntPtr security,
        UIntPtr stackSize, IntPtr startAddress, IntPtr parameter,
        uint flags, out uint threadId);

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetExitCodeThread(IntPtr handle, out UIntPtr exitCode);

    [DllImport("kernel32.dll", SetLastError=true)]
    static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);

    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct MODULEENTRY32W
    {
        public uint dwSize;
        public uint th32ModuleID;
        public uint th32ProcessID;
        public uint GlblcntUsage;
        public uint ProccntUsage;
        public IntPtr modBaseAddr;
        public uint modBaseSize;
        public IntPtr hModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=256)]
        public string szModule;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst=260)]
        public string szExePath;
    }

    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern bool Module32FirstW(IntPtr snapshot, ref MODULEENTRY32W entry);

    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    static extern bool Module32NextW(IntPtr snapshot, ref MODULEENTRY32W entry);

    static bool ReadMemory(IntPtr process, IntPtr address, byte[] buffer)
    {
        UIntPtr read;
        return ReadProcessMemory(process, address, buffer,
            new UIntPtr((uint)buffer.Length), out read) &&
            read.ToUInt32() == (uint)buffer.Length;
    }

    static UInt32 UInt32At(byte[] buffer, int offset)
    {
        return BitConverter.ToUInt32(buffer, offset);
    }

    static bool TryGetMainModule(IntPtr process, uint pid,
        out IntPtr baseAddress, out uint baseSize,
        out string modulePath)
    {
        baseAddress = IntPtr.Zero;
        baseSize = 0;
        modulePath = "";
        IntPtr snapshot = CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snapshot == IntPtr.Zero || snapshot == (IntPtr)(-1))
            return false;
        try
        {
            MODULEENTRY32W entry = new MODULEENTRY32W();
            entry.dwSize = (uint)Marshal.SizeOf(entry);
            if (!Module32FirstW(snapshot, ref entry))
                return false;
            do
            {
                if (entry.szModule.Equals("popcapgame1.exe",
                    StringComparison.OrdinalIgnoreCase))
                {
                    baseAddress = entry.modBaseAddr;
                    baseSize = entry.modBaseSize;
                    modulePath = entry.szExePath;
                    return true;
                }
            } while (Module32NextW(snapshot, ref entry));
        }
        finally
        {
            CloseHandle(snapshot);
        }
        return false;
    }

    public static bool ValidateDll(string path, out string error)
    {
        error = "";
        if (String.IsNullOrEmpty(path) || !File.Exists(path))
        {
            error = "DLL not found: " + path;
            return false;
        }
        try
        {
            byte[] bytes = File.ReadAllBytes(path);
            if (bytes.Length < 0x40)
            {
                error = "DLL is too small to be a PE image.";
                return false;
            }
            if (bytes[0] != 'M' || bytes[1] != 'Z')
            {
                error = "DLL is not an MZ/PE image.";
                return false;
            }
            int peOffset = (int)UInt32At(bytes, 0x3C);
            if (peOffset < 0 || peOffset + 108 > bytes.Length)
            {
                error = "DLL PE header is malformed.";
                return false;
            }
            if (UInt32At(bytes, peOffset) != 0x00004550)
            {
                error = "DLL PE signature is missing.";
                return false;
            }
            ushort machine = BitConverter.ToUInt16(bytes, peOffset + 4);
            ushort magic = BitConverter.ToUInt16(bytes, peOffset + 24);
            if (machine != 0x014C)
            {
                error = "DLL is not 32-bit x86.";
                return false;
            }
            if (magic != 0x10B)
            {
                error = "DLL is not PE32.";
                return false;
            }
            return true;
        }
        catch (Exception ex)
        {
            error = "Could not parse DLL: " + ex.Message;
            return false;
        }
    }

    public static bool ValidateTarget(uint pid, out string fingerprint,
        out string error)
    {
        fingerprint = "";
        error = "";
        uint access = PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
        IntPtr process = OpenProcess(access, false, pid);
        if (process == IntPtr.Zero)
        {
            error = "Cannot open process PID " + pid +
                ": " + new Win32Exception(Marshal.GetLastWin32Error()).Message;
            return false;
        }
        try
        {
            IntPtr baseAddress;
            uint baseSize;
            string modulePath;
            if (!TryGetMainModule(process, pid, out baseAddress,
                out baseSize, out modulePath))
            {
                error = "Could not locate popcapgame1.exe module for PID " + pid +
                    ".";
                return false;
            }

            byte[] dos = new byte[64];
            if (!ReadMemory(process, baseAddress, dos))
            {
                error = "Could not read the process PE header.";
                return false;
            }
            if (dos[0] != 'M' || dos[1] != 'Z')
            {
                error = "Running process image does not begin with MZ.";
                return false;
            }
            int peOffset = BitConverter.ToInt32(dos, 0x3C);
            if (peOffset < 0 || peOffset > 0x1000)
            {
                error = "Running process PE offset is invalid.";
                return false;
            }
            byte[] nt = new byte[108];
            if (!ReadMemory(process,
                (IntPtr)((int)baseAddress + peOffset), nt))
            {
                error = "Could not read the running process NT headers.";
                return false;
            }
            if (UInt32At(nt, 0) != 0x00004550)
            {
                error = "Running process PE signature is missing.";
                return false;
            }
            ushort machine = BitConverter.ToUInt16(nt, 4);
            ushort magic = BitConverter.ToUInt16(nt, 24);
            uint timestamp = UInt32At(nt, 8);
            uint sizeOfImage = UInt32At(nt, 80);
            fingerprint = "PE32=" + (machine == 0x014C && magic == 0x10B) +
                " timestamp=0x" + timestamp.ToString("X8") +
                " SizeOfImage=0x" + sizeOfImage.ToString("X");
            if (machine != 0x014C || magic != 0x10B)
            {
                error = "Target process is not PE32 x86.";
                return false;
            }
            if (timestamp != 0x469B8AA5)
            {
                error = "Target timestamp mismatch. Expected 469B8AA5.";
                return false;
            }
            if (sizeOfImage != 0x002F1000)
            {
                error = "Target SizeOfImage mismatch. Expected 002F1000.";
                return false;
            }
            return true;
        }
        finally
        {
            CloseHandle(process);
        }
    }

    public static bool FindLoadLibraryW(IntPtr process,
        IntPtr kernelBase, out IntPtr address, out string error)
    {
        address = IntPtr.Zero;
        error = "";
        byte[] headers = new byte[0x1000];
        if (!ReadMemory(process, kernelBase, headers))
        {
            error = "Could not read kernel32 headers.";
            return false;
        }
        int peOffset = (int)UInt32At(headers, 0x3C);
        if (peOffset < 0 || peOffset + 0xF8 > headers.Length)
        {
            error = "kernel32 PE header is malformed.";
            return false;
        }
        if (UInt32At(headers, peOffset) != 0x00004550)
        {
            error = "kernel32 PE signature is missing.";
            return false;
        }
        int optionalOffset = peOffset + 24;
        uint exportRva = UInt32At(headers, optionalOffset + 96);
        if (exportRva == 0)
        {
            error = "kernel32 export table is missing.";
            return false;
        }

        byte[] exportDir = new byte[40];
        if (!ReadMemory(process,
            (IntPtr)((int)kernelBase + (int)exportRva), exportDir))
        {
            error = "Could not read kernel32 export table.";
            return false;
        }
        uint numberOfNames = UInt32At(exportDir, 24);
        uint addressOfFunctions = UInt32At(exportDir, 28);
        uint addressOfNames = UInt32At(exportDir, 32);
        uint addressOfNameOrdinals = UInt32At(exportDir, 36);

        for (uint i = 0; i < numberOfNames; ++i)
        {
            byte[] nameRvaBytes = new byte[4];
            byte[] ordinalBytes = new byte[2];
            if (!ReadMemory(process,
                (IntPtr)((int)kernelBase + (int)(addressOfNames + i * 4)),
                nameRvaBytes))
                continue;
            uint nameRva = UInt32At(nameRvaBytes, 0);
            if (!ReadMemory(process,
                (IntPtr)((int)kernelBase + (int)(addressOfNameOrdinals + i * 2)),
                ordinalBytes))
                continue;
            ushort ordinal = BitConverter.ToUInt16(ordinalBytes, 0);
            byte[] name = new byte[128];
            if (!ReadMemory(process,
                (IntPtr)((int)kernelBase + (int)nameRva), name))
                continue;
            int zero = Array.IndexOf(name, (byte)0);
            if (zero < 0)
                zero = name.Length;
            string exportName =
                Encoding.ASCII.GetString(name, 0, zero);
            if (!exportName.Equals("LoadLibraryW",
                StringComparison.Ordinal))
                continue;

            byte[] functionRvaBytes = new byte[4];
            if (!ReadMemory(process,
                (IntPtr)((int)kernelBase +
                    (int)(addressOfFunctions + ordinal * 4)),
                functionRvaBytes))
            {
                error = "Could not read LoadLibraryW export address.";
                return false;
            }
            uint functionRva = UInt32At(functionRvaBytes, 0);
            address = (IntPtr)((int)kernelBase + (int)functionRva);
            return true;
        }
        error = "LoadLibraryW was not found in kernel32 exports.";
        return false;
    }

    public static bool IsModuleLoaded(uint pid, string expectedPath,
        out string modulePath)
    {
        modulePath = "";
        IntPtr snapshot = CreateToolhelp32Snapshot(
            TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snapshot == IntPtr.Zero || snapshot == (IntPtr)(-1))
            return false;
        try
        {
            MODULEENTRY32W entry = new MODULEENTRY32W();
            entry.dwSize = (uint)Marshal.SizeOf(entry);
            if (!Module32FirstW(snapshot, ref entry))
                return false;
            do
            {
                modulePath = entry.szExePath;
                if (entry.szModule.Equals("PeggleAimProbe.dll",
                    StringComparison.OrdinalIgnoreCase) ||
                    (modulePath != null &&
                     modulePath.Equals(expectedPath,
                        StringComparison.OrdinalIgnoreCase)))
                    return true;
            } while (Module32NextW(snapshot, ref entry));
        }
        finally
        {
            CloseHandle(snapshot);
        }
        return false;
    }

    public static bool Inject(uint pid, string dllPath, out string error)
    {
        error = "";
        uint access = PROCESS_CREATE_THREAD |
            PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
            PROCESS_VM_READ | PROCESS_QUERY_INFORMATION;
        IntPtr process = OpenProcess(access, false, pid);
        if (process == IntPtr.Zero)
        {
            error = "Cannot open process for injection: " +
                new System.ComponentModel.Win32Exception(
                    Marshal.GetLastWin32Error()).Message;
            return false;
        }
        try
        {
            IntPtr kernelBase = IntPtr.Zero;
            IntPtr snapshot = CreateToolhelp32Snapshot(
                TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
            if (snapshot == IntPtr.Zero || snapshot == (IntPtr)(-1))
            {
                error = "Could not enumerate target modules.";
                return false;
            }
            try
            {
                MODULEENTRY32W entry = new MODULEENTRY32W();
                entry.dwSize = (uint)Marshal.SizeOf(entry);
                if (Module32FirstW(snapshot, ref entry))
                {
                    do
                    {
                        if (entry.szModule.StartsWith("kernel32",
                            StringComparison.OrdinalIgnoreCase))
                        {
                            kernelBase = entry.modBaseAddr;
                            break;
                        }
                    } while (Module32NextW(snapshot, ref entry));
                }
            }
            finally
            {
                CloseHandle(snapshot);
            }
            if (kernelBase == IntPtr.Zero)
            {
                error = "Could not locate kernel32.dll in target process.";
                return false;
            }

            IntPtr loadLibrary;
            string loadError;
            if (!FindLoadLibraryW(process, kernelBase,
                out loadLibrary, out loadError))
            {
                error = loadError;
                return false;
            }

            byte[] dllBytes = Encoding.Unicode.GetBytes(dllPath + "\0");
            IntPtr remote = VirtualAllocEx(process, IntPtr.Zero,
                new UIntPtr((uint)dllBytes.Length),
                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (remote == IntPtr.Zero)
            {
                error = "VirtualAllocEx failed: " +
                    new System.ComponentModel.Win32Exception(
                        Marshal.GetLastWin32Error()).Message;
                return false;
            }
            try
            {
                UIntPtr written;
                if (!WriteProcessMemory(process, remote, dllBytes,
                    new UIntPtr((uint)dllBytes.Length), out written))
                {
                    error = "Could not write DLL path to target: " +
                        new System.ComponentModel.Win32Exception(
                            Marshal.GetLastWin32Error()).Message;
                    return false;
                }

                uint threadId;
                IntPtr thread = CreateRemoteThread(process, IntPtr.Zero,
                    UIntPtr.Zero, loadLibrary, remote, 0, out threadId);
                if (thread == IntPtr.Zero)
                {
                    error = "CreateRemoteThread failed: " +
                        new System.ComponentModel.Win32Exception(
                            Marshal.GetLastWin32Error()).Message;
                    return false;
                }
                try
                {
                    uint wait = WaitForSingleObject(thread, 5000);
                    if (wait == WAIT_TIMEOUT)
                    {
                        error = "Remote LoadLibrary thread timed out.";
                        return false;
                    }
                    UIntPtr exitCode;
                    if (!GetExitCodeThread(thread, out exitCode) ||
                        exitCode.ToUInt32() == 0)
                    {
                        error = "Remote LoadLibraryW returned NULL. " +
                            "DLL dependencies or architecture may be wrong.";
                        return false;
                    }
                }
                finally
                {
                    CloseHandle(thread);
                }
            }
            finally
            {
                VirtualFreeEx(process, remote, UIntPtr.Zero, MEM_RELEASE);
            }

            for (int i = 0; i < 20; ++i)
            {
                string loadedPath;
                if (IsModuleLoaded(pid, dllPath, out loadedPath))
                    return true;
                System.Threading.Thread.Sleep(100);
            }
            error = "Remote thread completed but PeggleAimProbe.dll was not " +
                "confirmed in the process module list.";
            return false;
        }
        finally
        {
            CloseHandle(process);
        }
    }
}
"@

Add-Type -TypeDefinition $source -Language CSharp -ErrorAction Stop

$scriptDirectory = Split-Path -Parent $MyInvocation.MyCommand.Path
$dllPath = Join-Path $scriptDirectory "PeggleAimProbe.dll"

$form = New-Object System.Windows.Forms.Form
$form.Text = "Peggle Aim Probe Injector"
$form.Size = New-Object System.Drawing.Size(520, 260)
$form.StartPosition = "CenterScreen"
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false

$label = New-Object System.Windows.Forms.Label
$label.Location = New-Object System.Drawing.Point(20, 20)
$label.Size = New-Object System.Drawing.Size(470, 22)
$label.Text = "Target: popcapgame1.exe only"
$form.Controls.Add($label)

$processCombo = New-Object System.Windows.Forms.ComboBox
$processCombo.Location = New-Object System.Drawing.Point(20, 50)
$processCombo.Size = New-Object System.Drawing.Size(470, 24)
$processCombo.DropDownStyle = "DropDownList"
$form.Controls.Add($processCombo)

$status = New-Object System.Windows.Forms.TextBox
$status.Location = New-Object System.Drawing.Point(20, 85)
$status.Size = New-Object System.Drawing.Size(470, 60)
$status.Multiline = $true
$status.ReadOnly = $true
$status.ScrollBars = "Vertical"
$status.Text = "Refresh to find popcapgame1.exe."
$form.Controls.Add($status)

$refresh = New-Object System.Windows.Forms.Button
$refresh.Text = "Refresh"
$refresh.Location = New-Object System.Drawing.Point(20, 160)
$refresh.Size = New-Object System.Drawing.Size(100, 32)
$form.Controls.Add($refresh)

$inject = New-Object System.Windows.Forms.Button
$inject.Text = "Inject"
$inject.Location = New-Object System.Drawing.Point(125, 160)
$inject.Size = New-Object System.Drawing.Size(100, 32)
$inject.Enabled = $false
$form.Controls.Add($inject)

$close = New-Object System.Windows.Forms.Button
$close.Text = "Close"
$close.Location = New-Object System.Drawing.Point(390, 160)
$close.Size = New-Object System.Drawing.Size(100, 32)
$close.Add_Click({ $form.Close() })
$form.Controls.Add($close)

$processCombo.Add_SelectedIndexChanged({
    if ($processCombo.SelectedItem) {
        $inject.Enabled = $true
        $status.Text = "Selected " + $processCombo.SelectedItem
    }
})

$refresh.Add_Click({
    $processCombo.Items.Clear()
    $inject.Enabled = $false
    $processes = @(
        Get-Process -Name popcapgame1 -ErrorAction SilentlyContinue
    )
    if ($processes.Count -eq 0) {
        $status.Text = "FAIL: popcapgame1.exe is not running."
        return
    }

    foreach ($process in $processes) {
        $path = ""
        try {
            $path = $process.MainModule.FileName
        } catch {
            $path = "<path unavailable>"
        }
        $processCombo.Items.Add(
            "PID $($process.Id) - $path"
        )
    }
    $processCombo.SelectedIndex = 0
    $status.Text = ("Found {0} popcapgame1.exe process(es)." -f
        $processes.Count)
})

$injectAction = {
    $dllError = ""
    $fingerprint = ""
    $targetError = ""
    $injectError = ""

    if ([IntPtr]::Size -ne 4) {
        $status.Text = "FAIL: launcher is not 32-bit."
        return
    }
    if (![PeggleInjector]::ValidateDll($dllPath, [ref]$dllError)) {
        $status.Text = "FAIL: " + $dllError
        return
    }

    if ([string]::IsNullOrWhiteSpace($processCombo.Text)) {
        $status.Text = "FAIL: select a process."
        return
    }

    $match = [regex]::Match($processCombo.Text, "^PID (\d+)")
    if (!$match.Success) {
        $status.Text = "FAIL: PID not found in selection."
        return
    }
    $targetProcessId = [uint32]$match.Groups[1].Value

    if ($TestMode) {
        $fingerprint = "TEST STUB PE32=true timestamp=469B8AA5 SizeOfImage=002F1000"
        $status.Text = "TEST PASS: parsed target PID " +
            $targetProcessId +
            "; ValidateTarget and Inject are stubbed; no process or injection."
        return
    }

    if (![PeggleInjector]::ValidateTarget(
        $targetProcessId, [ref]$fingerprint, [ref]$targetError)) {
        $status.Text = "FAIL: " + $targetError
        return
    }
    $status.Text = "PASS: " + $fingerprint

    if (![PeggleInjector]::Inject($targetProcessId, $dllPath, [ref]$injectError)) {
        $status.Text = "FAIL: " + $injectError
        return
    }
    $status.Text = "SUCCESS: PeggleAimProbe.dll loaded in PID " +
        $targetProcessId + "`r`n" +
        "Look for the Probe badge; F1 menu / F2 trajectory."
}
$inject.Add_Click($injectAction)

$form.Add_Shown({
    $form.Activate()
    if (-not $TestMode) {
        $refresh.PerformClick()
    }
})

if ($TestMode) {
    $processCombo.Items.Clear()
    $processCombo.Items.Add("PID 1234 - test process")
    $processCombo.SelectedIndex = 0
    $originalDllPath = $dllPath

    $dllPath = Join-Path $scriptDirectory "missing-PeggleAimProbe.dll"
    . $injectAction
    $failureStatus = $status.Text

    $dllPath = $originalDllPath
    . $injectAction
    $successStatus = $status.Text

    Write-Output ("VALIDATION FAILURE TEST: " + $failureStatus)
    Write-Output ("VALIDATION SUCCESS TEST: " + $successStatus)
    $form.Dispose()
}
else {
    [void]$form.ShowDialog()
}
