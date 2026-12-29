# Peggle Aim Probe Launcher

This folder contains a Peggle-only GUI launcher for the 32-bit
`PeggleAimProbe.dll`.

## Quick start

1. Start `popcapgame1.exe` and load/start a level.
2. Run `Inject-PeggleAimProbe.bat`.
3. Confirm the process list shows `PID ... - popcapgame1.exe`.
4. Click **Inject**.
5. Wait for `SUCCESS: PeggleAimProbe.dll loaded in PID ...`.
6. Look for the `Peggle Probe F1` badge. Press F1 for the menu and F2 for the
   trajectory.

Use **Close** to close the launcher. Closing the launcher does not unload the
DLL or otherwise modify the game.

## Failure handling

The launcher will report:

- process missing
- wrong process PE32, timestamp, or `SizeOfImage`
- wrong launcher bitness
- missing or wrong DLL
- process permission/OpenProcess failure
- virtual allocation or remote-memory failure
- remote thread failure or timeout
- DLL module not confirmed after injection

No success is reported unless the remote thread returns a module handle and
`PeggleAimProbe.dll` appears in the process module list.

## Safe test mode

Run:

```bat
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File PeggleAimProbeLauncher.ps1 -TestMode
```

Test mode runs the real missing-DLL and PE32/x86 validation paths, parses a
stub PID, and skips `ValidateTarget`, `Inject`, process access, and remote
threads.

## Diagnostics

Use Process Hacker or Windows Debug/DebugView to capture
`[PeggleAimProbe]` OutputDebugString messages. The launcher and DLL do not
install into the game, modify the executable or assets, replace dgVoodoo
`ddraw.dll`, or write save files.

To remove the prototype, restart `popcapgame1.exe`. The launcher itself is
reversible and only opens a remote thread that calls `LoadLibraryW`.
