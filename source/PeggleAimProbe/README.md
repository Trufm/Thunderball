# Peggle Aim Probe

This is a 32-bit DLL prototype. It only:

- Verifies the loading host is PE32.
- Verifies the host PE timestamp and `SizeOfImage`.
- Logs the verification result to `OutputDebugStringA`.
- Exposes `ProbeVerifyHostBuild` and `ProbeGetStatus` for a debugger or host-side loader.
- Adds an in-process layered overlay with an F1 menu and F2 trajectory toggle.
- Uses verified source mapping to locate `gSexyApp`, `Board`, `Gun`, and `LogicMgr`
  and reports them through `ProbeRunDiagnostic`.

It does not patch instructions or ddraw/dgVoodoo, write game memory, change files or
assets, proxy `ddraw.dll`, or implement aim/shot AI.

The overlay does not accept mouse input and should not consume F1/F2 while closed.
The close/restart behavior is unload the DLL or restart `popcapgame1.exe`; no save
file or executable is modified.

## In-game controls

- `F1` - show or hide the mod menu.
- `F2` - show or hide the trajectory line while the menu is open.

When the native scene chain resolves, the trajectory uses live Gun angle/origin,
launcher speed, gravity, ball radius, board bounds, Board object vectors, and native
guide points. Peg collisions are a circle/bounds approximation rather than a hook
into the game's native collision implementation. If native guide points are
present, they are drawn directly; otherwise the in-process predictor draws a
predicted reflection path. If the scene chain cannot be resolved, no trajectory is
drawn. Runtime object discovery and guide fidelity are still unverified until the
DLL is injected and `ProbeRunDiagnostic` is exercised in-game.

## Build

The repository preset produces the `PeggleAimProbe.dll` target:

```powershell
cmake --workflow --preset release-x86
```

The DLL will be under the CMake build output directory.

## Expected runtime build

The prototype refuses to report success unless all of these match the provided
runtime information:

- Architecture: PE32 / x86
- PE timestamp: `0x469B8AA5`
- `SizeOfImage`: `0x2F1000`

Status values:

- `0` - match
- `1` - host is not PE32
- `2` - timestamp mismatch
- `3` - `SizeOfImage` mismatch
- `4` - host unavailable
- `5` - malformed/unreadable PE

## Unverified live mapping

The log evidence is strong but not a confirmed runtime object graph:

- A log root plus `0xE0` appeared to align with aim labels as normalized radians.
- Source evidence identifies `LogicMgr::mUnk0xe0` as the normalized angle and
  `LogicMgr::SetGunAngle` normalizes it.
- The attached earlier reference called this field a degree angle. That reference
  conflicts with source evidence; the degree interpretation is not used here.
- The log root has not been conclusively identified as the `LogicMgr` instance.
- `Gun::mAngle` is at `+0x150`, `mGuidePoints` at `+0x1C4`, bouncy guide at
  `+0x194`, and `GetMaxGuideLength()` returns 40 or 80.
- `Gun::DrawGuide`, `Gun::DrawBouncyGuide`, and `Gun::UpdateBouncyGuide` are
  stubs in the decompilation. Their live implementations and guide-point
  semantics cannot be assumed from reconstructed source.

The runtime scanner reads `gSexyApp -> ThunderballApp::mBoard -> Board::mGun`,
`Board::mLogicMgr`, `Gun::mAngle`, `Gun::mGuidePoints`, and Board object vectors.
It does not assume an arbitrary root plus `+0xE0` is `LogicMgr`. The current
mapping is verified against source layout, but its live runtime behavior is
unverified until injected into a matching executable.

## Loading

Use a trusted 32-bit DLL loader/injector outside the repository. This prototype
does not install a loader or modify `popcapgame1.exe`. The DLL should be loaded
while the verified game build is running and unloaded before closing or restarting
the game. Do not place it in a directory used by dgVoodoo or overwrite `ddraw.dll`.

`ProbeRunDiagnostic` can be called from a debugger or injector to log the resolved
native addresses and counts to `OutputDebugStringA`.

## Hotkey diagnostics

The DLL now polls F1 and F2 in the overlay timer thread as a fallback even if
`RegisterHotKey` is rejected by another application. A small `Peggle Probe F1`
badge should remain visible while the menu is closed. OutputDebugString markers
include:

- `DllMain process attach`
- `Overlay thread started`
- `Overlay window created`
- `F1 RegisterHotKey result`
- `F2 RegisterHotKey result`
- `Overlay timer installed`
- `Host window selected`
- `F1 edge toggled` or `F2 edge toggled`
- `ProbeRunDiagnostic` native scene counts
