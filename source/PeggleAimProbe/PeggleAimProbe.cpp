#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <math.h>
#include <stdio.h>
#include <string.h>

namespace {

enum ProbeStatus
{
    PROBE_STATUS_MATCH = 0,
    PROBE_STATUS_NOT_PE32 = 1,
    PROBE_STATUS_TIMESTAMP_MISMATCH = 2,
    PROBE_STATUS_IMAGE_SIZE_MISMATCH = 3,
    PROBE_STATUS_HOST_UNAVAILABLE = 4,
    PROBE_STATUS_MALFORMED_PE = 5
};

const DWORD EXPECTED_TIMESTAMP = 0x469B8AA5;
const DWORD EXPECTED_SIZE_OF_IMAGE = 0x2F1000;

struct NativePeg
{
    float left;
    float top;
    float right;
    float bottom;
};

struct NativeGuidePoint
{
    float x;
    float y;
};

struct NativeScene
{
    bool found;
    DWORD board;
    DWORD gun;
    DWORD logic;
    float originX;
    float originY;
    float angle;
    float speed;
    float gravity;
    float ballRadius;
    float boardLeft;
    float boardTop;
    float boardRight;
    float boardBottom;
    int pegCount;
    NativePeg pegs[128];
    int guideCount;
    NativeGuidePoint guide[80];
};

ProbeStatus gStatus = PROBE_STATUS_HOST_UNAVAILABLE;
volatile bool gMenuVisible = false;
volatile bool gTrajectoryVisible = false;
HWND gHostWindow = NULL;
HWND gOverlayWindow = NULL;
HWND gFirstProcessWindow = NULL;
volatile bool gF1Previous = false;
volatile bool gF2Previous = false;
volatile bool gHostLogged = false;
volatile bool gHotkeyLogged = false;
NativeScene gScene;

ProbeStatus VerifyHostBuild()
{
    HMODULE host = GetModuleHandleA(NULL);
    if (host == NULL)
        return PROBE_STATUS_HOST_UNAVAILABLE;

    unsigned char* image = reinterpret_cast<unsigned char*>(host);
    IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return PROBE_STATUS_MALFORMED_PE;
    if (dos->e_lfanew < 0 ||
        (unsigned int) dos->e_lfanew >
        EXPECTED_SIZE_OF_IMAGE - sizeof(IMAGE_NT_HEADERS))
        return PROBE_STATUS_MALFORMED_PE;

    IMAGE_NT_HEADERS* nt =
        reinterpret_cast<IMAGE_NT_HEADERS*>(image + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return PROBE_STATUS_MALFORMED_PE;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_I386 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC)
        return PROBE_STATUS_NOT_PE32;
    if (nt->FileHeader.TimeDateStamp != EXPECTED_TIMESTAMP)
        return PROBE_STATUS_TIMESTAMP_MISMATCH;
    if (nt->OptionalHeader.SizeOfImage != EXPECTED_SIZE_OF_IMAGE)
        return PROBE_STATUS_IMAGE_SIZE_MISMATCH;
    return PROBE_STATUS_MATCH;
}

void LogStatus(ProbeStatus status)
{
    const char* detail = "unknown";
    switch (status)
    {
    case PROBE_STATUS_MATCH: detail = "MATCH"; break;
    case PROBE_STATUS_NOT_PE32: detail = "NOT_PE32"; break;
    case PROBE_STATUS_TIMESTAMP_MISMATCH: detail = "TIMESTAMP_MISMATCH"; break;
    case PROBE_STATUS_IMAGE_SIZE_MISMATCH: detail = "SIZE_OF_IMAGE_MISMATCH"; break;
    case PROBE_STATUS_HOST_UNAVAILABLE: detail = "HOST_UNAVAILABLE"; break;
    case PROBE_STATUS_MALFORMED_PE: detail = "MALFORMED_PE"; break;
    }

    char message[256];
    _snprintf(message, sizeof(message),
        "[PeggleAimProbe] %s; PE32 timestamp=0x469B8AA5 SizeOfImage=0x2F1000",
        detail);
    message[sizeof(message) - 1] = '\0';
    OutputDebugStringA(message);
}

void LogDiagnostic(const char* format, DWORD value)
{
    char message[256];
    _snprintf(message, sizeof(message), "[PeggleAimProbe] %s %08X", format, value);
    message[sizeof(message) - 1] = '\0';
    OutputDebugStringA(message);
}

bool IsReadable(DWORD address, SIZE_T size)
{
    if (address < 0x10000)
        return false;
    MEMORY_BASIC_INFORMATION info;
    if (VirtualQuery((LPCVOID) address, &info, sizeof(info)) == 0)
        return false;
    if (info.State != MEM_COMMIT ||
        (info.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0)
        return false;
    if (address + size < address)
        return false;
    if (address + size >
        (DWORD) info.BaseAddress + info.RegionSize)
        return false;
    return true;
}

bool ReadDword(DWORD address, DWORD& value)
{
    if (!IsReadable(address, sizeof(DWORD)))
        return false;
    value = *(DWORD*) address;
    return true;
}

bool ReadFloat(DWORD address, float& value)
{
    if (!IsReadable(address, sizeof(float)))
        return false;
    value = *(float*) address;
    return value == value && fabs(value) < 100000.0f;
}

bool ReadInt(DWORD address, int& value)
{
    if (!IsReadable(address, sizeof(int)))
        return false;
    value = *(int*) address;
    return true;
}

void FindNativeScene()
{
    memset(&gScene, 0, sizeof(gScene));
    if (gStatus != PROBE_STATUS_MATCH)
        return;

    HMODULE host = GetModuleHandleA(NULL);
    if (host == NULL)
        return;
    DWORD base = (DWORD) host;

    DWORD sexyApp = 0;
    if (!ReadDword(base + 0x287394, sexyApp) ||
        !IsReadable(sexyApp + 0x7BC, 4))
        return;

    DWORD board = 0;
    if (!ReadDword(sexyApp + 0x7B8, board) ||
        !IsReadable(board, 0x248))
        return;

    DWORD gun = 0;
    DWORD logic = 0;
    if (!ReadDword(board + 0xBC, gun) ||
        !ReadDword(board + 0x154, logic) ||
        !IsReadable(gun, 0x1E4))
        return;

    float gunX = 0.0f;
    float gunY = 0.0f;
    float angle = 0.0f;
    float speed = 0.0f;
    if (!ReadFloat(gun + 0x114, gunX) ||
        !ReadFloat(gun + 0x118, gunY) ||
        !ReadFloat(gun + 0x150, angle) ||
        !ReadFloat(gun + 0x160, speed))
        return;

    int boardX = 0;
    int boardY = 0;
    int boardWidth = 0;
    int boardHeight = 0;
    if (!ReadInt(board + 0x1A8, boardX) ||
        !ReadInt(board + 0x1AC, boardY) ||
        !ReadInt(board + 0x1B0, boardWidth) ||
        !ReadInt(board + 0x1B4, boardHeight) ||
        boardWidth <= 0 || boardHeight <= 0 ||
        boardWidth > 2000 || boardHeight > 2000)
        return;

    float gravity = 0.05f;
    float ballRadius = 6.0f;
    ReadFloat(base + 0x249D80, gravity);
    ReadFloat(base + 0x249D78, ballRadius);

    DWORD ball = 0;
    if (ReadDword(gun + 0x1C0, ball) &&
        IsReadable(ball, 0x190))
    {
        float vx = 0.0f;
        float vy = 0.0f;
        float cx = 0.0f;
        float cy = 0.0f;
        float radius = 0.0f;
        if (ReadFloat(ball + 0xFC, vx) &&
            ReadFloat(ball + 0x100, vy) &&
            fabs(vx) + fabs(vy) > 0.1f &&
            ReadFloat(ball + 0xEC, cx) &&
            ReadFloat(ball + 0xF0, cy) &&
            ReadFloat(ball + 0x13C, radius) &&
            radius > 1.0f)
        {
            gunX = cx;
            gunY = cy;
            angle = atan2(-vy, vx);
            speed = sqrt(vx * vx + vy * vy);
            ballRadius = radius;
        }
    }

    gScene.found = true;
    gScene.board = board;
    gScene.gun = gun;
    gScene.logic = logic;
    gScene.originX = (float) boardX + gunX;
    gScene.originY = (float) boardY + gunY;
    gScene.angle = angle;
    gScene.speed = speed;
    gScene.gravity = gravity;
    gScene.ballRadius = ballRadius;
    gScene.boardLeft = (float) boardX;
    gScene.boardTop = (float) boardY;
    gScene.boardRight = (float) (boardX + boardWidth);
    gScene.boardBottom = (float) (boardY + boardHeight);

    DWORD guideStart = 0;
    DWORD guideEnd = 0;
    if (ReadDword(gun + 0x1C4, guideStart) &&
        ReadDword(gun + 0x1C8, guideEnd) &&
        guideEnd >= guideStart)
    {
        DWORD bytes = guideEnd - guideStart;
        int count = (int) (bytes / 8);
        if (count > 80)
            count = 80;
        for (int i = 0; i < count; ++i)
        {
            DWORD address = guideStart + (DWORD) i * 8;
            float x = 0.0f;
            float y = 0.0f;
            if (ReadFloat(address, x) && ReadFloat(address + 4, y))
            {
                gScene.guide[gScene.guideCount].x =
                    (float) boardX + x;
                gScene.guide[gScene.guideCount].y =
                    (float) boardY + y;
                gScene.guideCount++;
            }
        }
    }

    const DWORD offsets[6] = { 0x1F4, 0x204, 0x214, 0x224, 0x234, 0x244 };
    for (int v = 0; v < 6 && gScene.pegCount < 128; ++v)
    {
        DWORD vector = board + offsets[v];
        DWORD start = 0;
        DWORD end = 0;
        if (!ReadDword(vector, start) ||
            !ReadDword(vector + 4, end) ||
            end < start)
            continue;
        int count = (int) ((end - start) / 4);
        if (count > 256)
            count = 256;

        for (int i = 0;
            i < count && gScene.pegCount < 128;
            ++i)
        {
            DWORD object = 0;
            if (!ReadDword(start + (DWORD) i * 4, object) ||
                !IsReadable(object, 0xE4))
                continue;

            float left = 0.0f;
            float top = 0.0f;
            float right = 0.0f;
            float bottom = 0.0f;
            if (!ReadFloat(object + 0x14, left) ||
                !ReadFloat(object + 0x18, top) ||
                !ReadFloat(object + 0x1C, right) ||
                !ReadFloat(object + 0x20, bottom))
                continue;

            left += boardX;
            top += boardY;
            right += boardX;
            bottom += boardY;
            float width = right - left;
            float height = bottom - top;
            if (width < 5.0f || width > 80.0f ||
                height < 5.0f || height > 80.0f)
                continue;
            if (left < gScene.boardLeft - 100.0f ||
                right > gScene.boardRight + 100.0f ||
                top < gScene.boardTop - 100.0f ||
                bottom > gScene.boardBottom + 100.0f)
                continue;

            gScene.pegs[gScene.pegCount].left = left;
            gScene.pegs[gScene.pegCount].top = top;
            gScene.pegs[gScene.pegCount].right = right;
            gScene.pegs[gScene.pegCount].bottom = bottom;
            gScene.pegCount++;
        }
    }
}

BOOL CALLBACK FindHostWindowProc(HWND window, LPARAM)
{
    DWORD processId = 0;
    GetWindowThreadProcessId(window, &processId);
    if (processId != GetCurrentProcessId() || !IsWindowVisible(window))
        return TRUE;
    if (gFirstProcessWindow == NULL)
        gFirstProcessWindow = window;
    char title[128] = "";
    GetWindowTextA(window, title, sizeof(title));
    if (strstr(title, "Peggle") != NULL)
    {
        gHostWindow = window;
        return FALSE;
    }
    return TRUE;
}

HWND FindHostWindow()
{
    gHostWindow = NULL;
    gFirstProcessWindow = NULL;
    EnumWindows(FindHostWindowProc, 0);
    if (gHostWindow == NULL)
        gHostWindow = gFirstProcessWindow;
    if (gHostWindow == NULL)
    {
        HWND foreground = GetForegroundWindow();
        DWORD processId = 0;
        if (foreground != NULL)
        {
            GetWindowThreadProcessId(foreground, &processId);
            if (processId == GetCurrentProcessId())
                gHostWindow = foreground;
        }
    }
    return gHostWindow;
}

void FillPixel(BYTE* pixels, int width, int height,
    int x, int y, int r, int g, int b)
{
    if (x < 0 || y < 0 || x >= width || y >= height)
        return;
    BYTE* pixel = pixels + (y * width + x) * 4;
    pixel[0] = (BYTE) b;
    pixel[1] = (BYTE) g;
    pixel[2] = (BYTE) r;
    pixel[3] = 255;
}

void DrawLine(BYTE* pixels, int width, int height,
    float x0f, float y0f, float x1f, float y1f)
{
    int x0 = (int) x0f;
    int y0 = (int) y0f;
    int x1 = (int) x1f;
    int y1 = (int) y1f;
    int dx = abs(x1 - x0);
    int sx = x0 < x1 ? 1 : -1;
    int dy = -abs(y1 - y0);
    int sy = y0 < y1 ? 1 : -1;
    int error = dx + dy;

    for (;;)
    {
        FillPixel(pixels, width, height, x0, y0, 80, 220, 255);
        FillPixel(pixels, width, height, x0 + 1, y0, 80, 220, 255);
        FillPixel(pixels, width, height, x0, y0 + 1, 80, 220, 255);
        if (x0 == x1 && y0 == y1)
            break;
        int twice = 2 * error;
        if (twice >= dy)
        {
            error += dy;
            x0 += sx;
        }
        if (twice <= dx)
        {
            error += dx;
            y0 += sy;
        }
    }
}

void FillRect(BYTE* pixels, int width, int height,
    int left, int top, int right, int bottom, int r, int g, int b)
{
    if (left < 0) left = 0;
    if (top < 0) top = 0;
    if (right > width) right = width;
    if (bottom > height) bottom = height;
    for (int y = top; y < bottom; ++y)
        for (int x = left; x < right; ++x)
            FillPixel(pixels, width, height, x, y, r, g, b);
}

void DrawNativeTrajectory(BYTE* pixels, int width, int height)
{
    if (!gScene.found)
        return;

    if (gScene.guideCount > 1)
    {
        for (int i = 1; i < gScene.guideCount; ++i)
        {
            DrawLine(pixels, width, height,
                gScene.guide[i - 1].x,
                gScene.guide[i - 1].y,
                gScene.guide[i].x,
                gScene.guide[i].y);
        }
        return;
    }

    float x = gScene.originX;
    float y = gScene.originY;
    float vx = gScene.speed * cos(gScene.angle);
    float vy = -gScene.speed * sin(gScene.angle);
    if (fabs(vx) + fabs(vy) < 0.1f)
    {
        vx = cos(gScene.angle) * 4.0f;
        vy = -sin(gScene.angle) * 4.0f;
    }

    for (int step = 0; step < 1200; ++step)
    {
        float oldX = x;
        float oldY = y;
        x += vx;
        y += vy;
        vy += gScene.gravity;

        if (x <= gScene.boardLeft)
        {
            x = gScene.boardLeft;
            vx = fabs(vx);
        }
        if (x >= gScene.boardRight)
        {
            x = gScene.boardRight;
            vx = -fabs(vx);
        }
        if (y <= gScene.boardTop)
        {
            y = gScene.boardTop;
            vy = fabs(vy);
        }
        if (y >= gScene.boardBottom)
            break;

        for (int i = 0; i < gScene.pegCount; ++i)
        {
            NativePeg& peg = gScene.pegs[i];
            float cx = (peg.left + peg.right) * 0.5f;
            float cy = (peg.top + peg.bottom) * 0.5f;
            float pr = ((peg.right - peg.left) +
                (peg.bottom - peg.top)) * 0.25f;
            float ox = x - cx;
            float oy = y - cy;
            float cr = pr + gScene.ballRadius;
            float dist2 = ox * ox + oy * oy;
            if (dist2 > 0.01f && dist2 < cr * cr)
            {
                float dist = sqrt(dist2);
                float nx = ox / dist;
                float ny = oy / dist;
                float dot = vx * nx + vy * ny;
                if (dot < 0.0f)
                {
                    vx -= 1.7f * dot * nx;
                    vy -= 1.7f * dot * ny;
                    x = cx + nx * (cr + 0.5f);
                    y = cy + ny * (cr + 0.5f);
                }
            }
        }
        DrawLine(pixels, width, height, oldX, oldY, x, y);
    }
}

void UpdateOverlayFrame(HWND window)
{
    bool f1Down =
        (GetAsyncKeyState(VK_F1) & 0x8000) != 0;
    bool f2Down =
        (GetAsyncKeyState(VK_F2) & 0x8000) != 0;
    if (f1Down && !gF1Previous)
    {
        gMenuVisible = !gMenuVisible;
        LogDiagnostic("F1 edge toggled", VK_F1);
    }
    if (f2Down && !gF2Previous &&
        gStatus == PROBE_STATUS_MATCH)
    {
        gTrajectoryVisible = !gTrajectoryVisible;
        LogDiagnostic("F2 edge toggled", VK_F2);
    }
    gF1Previous = f1Down;
    gF2Previous = f2Down;

    if (gStatus != PROBE_STATUS_MATCH)
    {
        gMenuVisible = false;
        gTrajectoryVisible = false;
    }

    HWND host = FindHostWindow();
    if (host == NULL)
    {
        host = GetDesktopWindow();
        if (!gHostLogged)
            LogDiagnostic("FALLBACK desktop host selected", (DWORD) host);
    }
    if (!gHostLogged)
    {
        LogDiagnostic("Host window selected", (DWORD) host);
        gHostLogged = true;
    }
    RECT rect;
    POINT origin = { 0, 0 };
    if (host == GetDesktopWindow())
    {
        GetWindowRect(host, &rect);
        origin.x = rect.left;
        origin.y = rect.top;
    }
    else
    {
        if (!GetClientRect(host, &rect))
            return;
        if (!ClientToScreen(host, &origin))
            return;
    }

    int width = rect.right - rect.left;
    int height = rect.bottom - rect.top;
    if (width <= 0 || height <= 0)
        return;
    SetWindowPos(window, HWND_TOPMOST, origin.x, origin.y, width, height,
        SWP_NOACTIVATE);

    BITMAPINFOHEADER bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.biSize = sizeof(bmi);
    bmi.biWidth = width;
    bmi.biHeight = -height;
    bmi.biPlanes = 1;
    bmi.biBitCount = 32;
    bmi.biCompression = BI_RGB;

    HDC screen = GetDC(window);
    HDC memory = CreateCompatibleDC(screen);
    void* pixels = NULL;
    HBITMAP bitmap = CreateDIBSection(memory,
        (BITMAPINFO*) &bmi, DIB_RGB_COLORS, &pixels, NULL, 0);
    if (bitmap == NULL || pixels == NULL)
    {
        DeleteDC(memory);
        ReleaseDC(window, screen);
        return;
    }
    HBITMAP old = (HBITMAP) SelectObject(memory, bitmap);
    memset(pixels, 0, (SIZE_T) width * (SIZE_T) height * 4);
    BYTE* bytes = (BYTE*) pixels;

    if (gMenuVisible)
    {
        FillRect(bytes, width, height, 10, 10, 300, 158, 20, 24, 32);
        FillRect(bytes, width, height, 10, 10, 300, 14, 70, 180, 220);

        HFONT font = CreateFontA(18, 0, 0, 0, FW_NORMAL, FALSE, FALSE,
            FALSE, ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_SWISS, "Arial");
        SelectObject(memory, font);
        SetBkMode(memory, TRANSPARENT);
        SetTextColor(memory, RGB(255, 255, 255));
        TextOutA(memory, 18, 22, "Peggle Aim Probe", 16);

        char status[128];
        _snprintf(status, sizeof(status), "Build: %s",
            gStatus == PROBE_STATUS_MATCH ? "MATCH" : "BLOCKED");
        status[sizeof(status) - 1] = '\0';
        TextOutA(memory, 18, 48, status, (int) strlen(status));
        TextOutA(memory, 18, 72, "F1 - hide menu", 14);

        char native[128];
        _snprintf(native, sizeof(native),
            "Native:%s pegs:%d guides:%d",
            gScene.found ? "FOUND" : "NOT FOUND",
            gScene.pegCount, gScene.guideCount);
        native[sizeof(native) - 1] = '\0';
        TextOutA(memory, 18, 96, native, (int) strlen(native));
        TextOutA(memory, 18, 120,
            gTrajectoryVisible ? "F2 - hide trajectory"
                               : "F2 - show trajectory",
            19);
        TextOutA(memory, 18, 144,
            gScene.found ? "Native angle/origin/pegs"
                         : "Native scene unavailable",
            gScene.found ? 25 : 25);

        for (int y = 0; y < height; ++y)
        {
            for (int x = 0; x < width; ++x)
            {
                BYTE* pixel = bytes + (y * width + x) * 4;
                if (pixel[0] != 0 || pixel[1] != 0 || pixel[2] != 0)
                    pixel[3] = 255;
            }
        }
        DeleteObject(font);
    }
    else
    {
        int badgeLeft = width - 190;
        if (badgeLeft < 0)
            badgeLeft = 0;
        FillRect(bytes, width, height, badgeLeft, 10, width - 10, 36,
            20, 24, 32);

        HFONT font = CreateFontA(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE,
            FALSE, ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
            ANTIALIASED_QUALITY, DEFAULT_PITCH | FF_SWISS, "Arial");
        SelectObject(memory, font);
        SetBkMode(memory, TRANSPARENT);
        SetTextColor(memory, RGB(255, 255, 255));
        char badge[64];
        _snprintf(badge, sizeof(badge), "Peggle Probe F1 | %s",
            gStatus == PROBE_STATUS_MATCH ? "MATCH" : "BLOCKED");
        badge[sizeof(badge) - 1] = '\0';
        TextOutA(memory, badgeLeft + 8, 18, badge, (int) strlen(badge));

        for (int y = 0; y < height; ++y)
        {
            for (int x = 0; x < width; ++x)
            {
                BYTE* pixel = bytes + (y * width + x) * 4;
                if (pixel[0] != 0 || pixel[1] != 0 || pixel[2] != 0)
                    pixel[3] = 255;
            }
        }
        DeleteObject(font);
    }

    if (gTrajectoryVisible &&
        gStatus == PROBE_STATUS_MATCH)
        DrawNativeTrajectory(bytes, width, height);

    POINT point = { 0, 0 };
    SIZE size = { width, height };
    BLENDFUNCTION blend;
    blend.BlendOp = AC_SRC_OVER;
    blend.BlendFlags = 0;
    blend.SourceConstantAlpha = 255;
    blend.AlphaFormat = AC_SRC_ALPHA;
    UpdateLayeredWindow(window, screen, &origin, &size,
        memory, &point, 0, &blend, ULW_ALPHA);

    SelectObject(memory, old);
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(window, screen);
}

LRESULT CALLBACK OverlayProc(HWND window, UINT message,
    WPARAM wParam, LPARAM)
{
    if (message == WM_HOTKEY)
    {
        if (wParam == 1)
        {
            gMenuVisible = !gMenuVisible;
            LogDiagnostic("WM_HOTKEY F1 toggled", VK_F1);
        }
        else if (wParam == 2 &&
            gStatus == PROBE_STATUS_MATCH)
        {
            gTrajectoryVisible = !gTrajectoryVisible;
            LogDiagnostic("WM_HOTKEY F2 toggled", VK_F2);
        }
    }
    else if (message == WM_TIMER)
    {
        FindNativeScene();
        UpdateOverlayFrame(window);
    }
    else if (message == WM_PAINT)
    {
        PAINTSTRUCT paint;
        BeginPaint(window, &paint);
        EndPaint(window, &paint);
    }
    else if (message == WM_DESTROY)
    {
        UnregisterHotKey(window, 1);
        UnregisterHotKey(window, 2);
        PostQuitMessage(0);
    }
    return DefWindowProcA(window, message, wParam, 0);
}

DWORD WINAPI OverlayThread(LPVOID)
{
    HINSTANCE instance = GetModuleHandleA(NULL);
    WNDCLASSA cls;
    memset(&cls, 0, sizeof(cls));
    cls.lpfnWndProc = OverlayProc;
    cls.hInstance = instance;
    cls.lpszClassName = "PeggleAimProbeOverlay";
    cls.hCursor = LoadCursorA(NULL, IDC_ARROW);
    RegisterClassA(&cls);

    gOverlayWindow = CreateWindowExA(
        WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE |
        WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
        cls.lpszClassName,
        "Peggle Aim Probe",
        WS_POPUP,
        0, 0, 100, 100,
        NULL, NULL, instance, NULL);
    if (gOverlayWindow == NULL)
    {
        LogDiagnostic("Overlay CreateWindow failed", GetLastError());
        return 0;
    }
    LogDiagnostic("Overlay window created", (DWORD) gOverlayWindow);

    BOOL f1Registered =
        RegisterHotKey(gOverlayWindow, 1, 0, VK_F1);
    BOOL f2Registered =
        RegisterHotKey(gOverlayWindow, 2, 0, VK_F2);
    LogDiagnostic("F1 RegisterHotKey result", f1Registered);
    LogDiagnostic("F2 RegisterHotKey result", f2Registered);
    SetTimer(gOverlayWindow, 1, 33, NULL);
    LogDiagnostic("Overlay timer installed", 33);
    ShowWindow(gOverlayWindow, SW_SHOWNOACTIVATE);

    MSG message;
    while (GetMessageA(&message, NULL, 0, 0))
    {
        TranslateMessage(&message);
        DispatchMessageA(&message);
    }
    return 0;
}

} // namespace

extern "C" __declspec(dllexport) unsigned int ProbeVerifyHostBuild()
{
    gStatus = VerifyHostBuild();
    LogStatus(gStatus);
    return (unsigned int) gStatus;
}

extern "C" __declspec(dllexport) unsigned int ProbeGetStatus()
{
    return (unsigned int) gStatus;
}

extern "C" __declspec(dllexport) unsigned int ProbeRunDiagnostic()
{
    if (gStatus == PROBE_STATUS_HOST_UNAVAILABLE)
        gStatus = VerifyHostBuild();
    FindNativeScene();

    char message[512];
    if (!gScene.found)
    {
        _snprintf(message, sizeof(message),
            "[PeggleAimProbe] Native scene NOT FOUND");
    }
    else
    {
        _snprintf(message, sizeof(message),
            "[PeggleAimProbe] Board=0x%08X Gun=0x%08X Logic=0x%08X "
            "origin=(%.2f,%.2f) angle=%.6f rad speed=%.3f "
            "gravity=%.4f radius=%.2f board=(%.0f,%.0f)-(%.0f,%.0f) "
            "pegs=%d guides=%d",
            gScene.board, gScene.gun, gScene.logic,
            gScene.originX, gScene.originY, gScene.angle, gScene.speed,
            gScene.gravity, gScene.ballRadius,
            gScene.boardLeft, gScene.boardTop,
            gScene.boardRight, gScene.boardBottom,
            gScene.pegCount, gScene.guideCount);
    }
    message[sizeof(message) - 1] = '\0';
    OutputDebugStringA(message);

    return gScene.found
        ? (unsigned int) gScene.pegCount |
          ((unsigned int) gScene.guideCount << 16)
        : 0;
}

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        gStatus = VerifyHostBuild();
        LogStatus(gStatus);
        LogDiagnostic("DllMain process attach", GetCurrentProcessId());
        HANDLE thread = CreateThread(NULL, 0, OverlayThread, NULL, 0, NULL);
        if (thread != NULL)
        {
            LogDiagnostic("Overlay thread started", GetThreadId(thread));
            CloseHandle(thread);
        }
        else
        {
            LogDiagnostic("Overlay thread CreateThread failed",
                GetLastError());
        }
    }
    else if (reason == DLL_PROCESS_DETACH && gOverlayWindow != NULL)
    {
        DestroyWindow(gOverlayWindow);
        gOverlayWindow = NULL;
    }
    return TRUE;
}
