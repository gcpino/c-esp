/**
 * @file cesp_tray.c
 * @brief Native Win32 System Tray + Live Telemetry GUI (cesp-vpn-tray.exe) for c-esp VPN.
 *        Zero external runtimes: pure C11 + Win32 GDI/Shell/Comdlg (~150 KB binary).
 */
#ifdef _WIN32

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>

#include "cesp_config.h"
#include "cesp_tunnel.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WM_TRAYICON       (WM_APP + 1)
#define ID_TIMER_UI       101
#define ID_BTN_TOGGLE     201
#define ID_BTN_BROWSE     202
#define ID_EDIT_PROFILE   203
#define ID_MENU_OPEN      301
#define ID_MENU_TOGGLE    302
#define ID_MENU_EXIT      303

/* Dark slate palette */
#define CLR_BG            RGB(18, 22, 30)
#define CLR_CARD          RGB(27, 33, 45)
#define CLR_BORDER        RGB(48, 58, 76)
#define CLR_TEXT          RGB(235, 240, 248)
#define CLR_MUTED         RGB(148, 163, 184)
#define CLR_GREEN         RGB(34, 197, 94)
#define CLR_AMBER         RGB(245, 158, 11)
#define CLR_RED           RGB(239, 68, 68)
#define CLR_ACCENT        RGB(56, 189, 248)

static HWND                g_hwnd;
static HWND                g_btn_toggle;
static HWND                g_btn_browse;
static HWND                g_edit_profile;
static HFONT               g_font_ui;
static HFONT               g_font_bold;
static HFONT               g_font_mono;
static HBRUSH              g_br_bg;
static HBRUSH              g_br_card;
static HICON               g_ico_gray;
static HICON               g_ico_amber;
static HICON               g_ico_green;
static NOTIFYICONDATAA     g_nid;
static cesp_tunnel_t      *g_tun;
static cesp_tunnel_stats_t g_stats;
static cesp_tun_state_t    g_last_icon_state = CESP_TUN_ERROR;
static char                g_profile_path[MAX_PATH] = "client.conf";
static int                 g_running = 0;

/* Create a crisp 16x16 colored circle icon in memory (zero .ico resource dependency) */
static HICON make_status_icon(COLORREF color) {
    uint32_t pixels[16 * 16];
    BITMAPV5HEADER bi;
    HBITMAP hbm_color, hbm_mask;
    ICONINFO ii;
    void *bits = NULL;
    HDC hdc;
    int x, y;
    uint8_t r = GetRValue(color), g = GetGValue(color), b = GetBValue(color);

    for (y = 0; y < 16; ++y) {
        for (x = 0; x < 16; ++x) {
            int dx = x * 2 - 15;
            int dy = y * 2 - 15;
            int d2 = dx * dx + dy * dy;
            if (d2 <= 165) {
                pixels[y * 16 + x] = (0xFFu << 24) | ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
            } else if (d2 <= 215) {
                pixels[y * 16 + x] = (0xFFu << 24) | (0x12u << 16) | (0x16u << 8) | 0x1Eu;
            } else {
                pixels[y * 16 + x] = 0u;
            }
        }
    }

    memset(&bi, 0, sizeof(bi));
    bi.bV5Size        = sizeof(bi);
    bi.bV5Width       = 16;
    bi.bV5Height      = -16;
    bi.bV5Planes      = 1;
    bi.bV5BitCount    = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask     = 0x00FF0000u;
    bi.bV5GreenMask   = 0x0000FF00u;
    bi.bV5BlueMask    = 0x000000FFu;
    bi.bV5AlphaMask   = 0xFF000000u;

    hdc = GetDC(NULL);
    hbm_color = CreateDIBSection(hdc, (BITMAPINFO *)&bi, DIB_RGB_COLORS, &bits, NULL, 0);
    ReleaseDC(NULL, hdc);
    if (bits) memcpy(bits, pixels, sizeof(pixels));
    hbm_mask = CreateBitmap(16, 16, 1, 1, NULL);

    memset(&ii, 0, sizeof(ii));
    ii.fIcon    = TRUE;
    ii.hbmMask  = hbm_mask;
    ii.hbmColor = hbm_color;
    {
        HICON ico = CreateIconIndirect(&ii);
        DeleteObject(hbm_color);
        DeleteObject(hbm_mask);
        return ico;
    }
}

static void update_tray_icon(cesp_tun_state_t st) {
    if (st == g_last_icon_state) return;
    g_last_icon_state = st;
    if (st == CESP_TUN_ESTABLISHED) {
        g_nid.hIcon = g_ico_green;
    } else if (st == CESP_TUN_CONNECTING || st == CESP_TUN_ROAMING ||
               st == CESP_TUN_REKEYING || st == CESP_TUN_RECONNECTING) {
        g_nid.hIcon = g_ico_amber;
    } else {
        g_nid.hIcon = g_ico_gray;
    }
    snprintf(g_nid.szTip, sizeof(g_nid.szTip), "c-esp PQ VPN — %s", cesp_tun_state_name(st));
    Shell_NotifyIconA(NIM_MODIFY, &g_nid);
}

static void toggle_connection(void) {
    if (g_running) {
        cesp_tunnel_stop(g_tun);
        g_running = 0;
        SetWindowTextA(g_btn_toggle, "Connect VPN");
        EnableWindow(g_edit_profile, TRUE);
        EnableWindow(g_btn_browse, TRUE);
    } else {
        cesp_vpn_profile_t prof;
        char err_buf[256];
        GetWindowTextA(g_edit_profile, g_profile_path, (int)sizeof(g_profile_path));
        if (cesp_profile_load(g_profile_path, &prof, err_buf, sizeof(err_buf)) != 0) {
            MessageBoxA(g_hwnd, err_buf, "c-esp VPN Profile Error", MB_OK | MB_ICONERROR);
            return;
        }
        if (cesp_tunnel_start(g_tun, &prof) != 0) {
            cesp_profile_wipe(&prof);
            MessageBoxA(g_hwnd, "Failed to start VPN thread", "c-esp VPN Error", MB_OK | MB_ICONERROR);
            return;
        }
        cesp_profile_wipe(&prof);
        g_running = 1;
        SetWindowTextA(g_btn_toggle, "Disconnect");
        EnableWindow(g_edit_profile, FALSE);
        EnableWindow(g_btn_browse, FALSE);
    }
    InvalidateRect(g_hwnd, NULL, FALSE);
}

static void browse_profile(void) {
    OPENFILENAMEA ofn;
    char file[MAX_PATH];
    memset(&ofn, 0, sizeof(ofn));
    snprintf(file, sizeof(file), "%s", g_profile_path);
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = g_hwnd;
    ofn.lpstrFilter = "c-esp Profiles (*.conf)\0*.conf\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile   = file;
    ofn.nMaxFile    = sizeof(file);
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (GetOpenFileNameA(&ofn)) {
        snprintf(g_profile_path, sizeof(g_profile_path), "%s", file);
        SetWindowTextA(g_edit_profile, g_profile_path);
    }
}

static void draw_card(HDC hdc, int x, int y, int w, int h) {
    HPEN pen = CreatePen(PS_SOLID, 1, CLR_BORDER);
    HPEN old_pen = (HPEN)SelectObject(hdc, pen);
    HBRUSH old_br = (HBRUSH)SelectObject(hdc, g_br_card);
    RoundRect(hdc, x, y, x + w, y + h, 10, 10);
    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);
    DeleteObject(pen);
}

static void draw_badge(HDC hdc, int x, int y, const char *text, COLORREF fg) {
    RECT rc = {x, y, x + 150, y + 22};
    HPEN pen = CreatePen(PS_SOLID, 1, fg);
    HPEN old_pen = (HPEN)SelectObject(hdc, pen);
    HBRUSH old_br = (HBRUSH)SelectObject(hdc, g_br_bg);
    RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 8, 8);
    SetTextColor(hdc, fg);
    SelectObject(hdc, g_font_ui);
    DrawTextA(hdc, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);
    DeleteObject(pen);
}

static void format_bytes(uint64_t b, char *out, size_t cap) {
    if (b >= 1024ULL * 1024ULL * 1024ULL) {
        snprintf(out, cap, "%.2f GB", (double)b / (1024.0 * 1024.0 * 1024.0));
    } else if (b >= 1024ULL * 1024ULL) {
        snprintf(out, cap, "%.2f MB", (double)b / (1024.0 * 1024.0));
    } else if (b >= 1024ULL) {
        snprintf(out, cap, "%.1f KB", (double)b / 1024.0);
    } else {
        snprintf(out, cap, "%llu B", (unsigned long long)b);
    }
}

static void paint_window(HWND hwnd) {
    PAINTSTRUCT ps;
    HDC hdc = BeginPaint(hwnd, &ps);
    RECT cr;
    COLORREF st_clr;
    char line[192], ip_s[16], dns_s[16], tx_s[32], rx_s[32];

    GetClientRect(hwnd, &cr);
    FillRect(hdc, &cr, g_br_bg);
    SetBkMode(hdc, TRANSPARENT);

    /* Status color */
    if (g_stats.state == CESP_TUN_ESTABLISHED) st_clr = CLR_GREEN;
    else if (g_stats.state == CESP_TUN_ERROR)  st_clr = CLR_RED;
    else if (g_stats.state == CESP_TUN_DISCONNECTED) st_clr = CLR_MUTED;
    else st_clr = CLR_AMBER;

    /* Header */
    SelectObject(hdc, g_font_bold);
    SetTextColor(hdc, CLR_TEXT);
    TextOutA(hdc, 20, 16, "c-esp Post-Quantum IPsec VPN", 28);

    {
        HBRUSH dot = CreateSolidBrush(st_clr);
        HBRUSH old_b = (HBRUSH)SelectObject(hdc, dot);
        HPEN old_p = (HPEN)SelectObject(hdc, GetStockObject(NULL_PEN));
        Ellipse(hdc, 20, 44, 32, 56);
        SelectObject(hdc, old_b);
        SelectObject(hdc, old_p);
        DeleteObject(dot);
    }
    SelectObject(hdc, g_font_bold);
    SetTextColor(hdc, st_clr);
    snprintf(line, sizeof(line), "%s", cesp_tun_state_name(g_stats.state));
    TextOutA(hdc, 40, 42, line, (int)strlen(line));

    /* Security badges */
    draw_badge(hdc, 20,  112, g_stats.cipher_label[0] ? g_stats.cipher_label : "AES-256-GCM", CLR_ACCENT);
    draw_badge(hdc, 178, 112, g_stats.pq_label[0]     ? g_stats.pq_label     : "RFC 9370 ML-KEM-768", CLR_GREEN);
    draw_badge(hdc, 336, 112, g_stats.mobike_active   ? "MOBIKE Active"      : "MOBIKE Ready", CLR_AMBER);

    /* Telemetry card */
    draw_card(hdc, 20, 146, 466, 128);
    SelectObject(hdc, g_font_mono);
    SetTextColor(hdc, CLR_TEXT);

    if (g_stats.virtual_ip) cesp_format_ipv4(g_stats.virtual_ip, ip_s);
    else strcpy(ip_s, "-");
    if (g_stats.dns_count > 0u) cesp_format_ipv4(g_stats.dns[0], dns_s);
    else strcpy(dns_s, "-");
    format_bytes(g_stats.tx_bytes, tx_s, sizeof(tx_s));
    format_bytes(g_stats.rx_bytes, rx_s, sizeof(rx_s));

    snprintf(line, sizeof(line), "Virtual IP : %-15s  DNS      : %s", ip_s, dns_s);
    TextOutA(hdc, 34, 158, line, (int)strlen(line));

    snprintf(line, sizeof(line), "Auth       : %-15s  Uptime   : %llu s",
             g_stats.auth_label[0] ? g_stats.auth_label : "-",
             (unsigned long long)g_stats.uptime_sec);
    TextOutA(hdc, 34, 180, line, (int)strlen(line));

    snprintf(line, sizeof(line), "TX Rate    : %6.2f Mbps      Total TX : %s", g_stats.tx_mbps, tx_s);
    TextOutA(hdc, 34, 202, line, (int)strlen(line));

    snprintf(line, sizeof(line), "RX Rate    : %6.2f Mbps      Total RX : %s", g_stats.rx_mbps, rx_s);
    TextOutA(hdc, 34, 224, line, (int)strlen(line));

    SetTextColor(hdc, CLR_MUTED);
    snprintf(line, sizeof(line), "Rekeys (Child/IKE): %u/%u | MOBIKE Roams: %u | [SEC] Drops: %u",
             (unsigned)g_stats.rekeys_child, (unsigned)g_stats.rekeys_ike,
             (unsigned)g_stats.mobike_roams, (unsigned)g_stats.sec_drops);
    TextOutA(hdc, 34, 248, line, (int)strlen(line));

    /* Live event log card */
    draw_card(hdc, 20, 286, 466, 156);
    SelectObject(hdc, g_font_ui);
    SetTextColor(hdc, CLR_MUTED);
    TextOutA(hdc, 34, 294, "Live IKEv2 / MOBIKE / Security Log:", 35);

    SelectObject(hdc, g_font_mono);
    SetTextColor(hdc, CLR_TEXT);
    {
        uint32_t total = g_stats.log_seq;
        uint32_t count = (total < 7u) ? total : 7u;
        uint32_t start = total - count;
        uint32_t i;
        for (i = 0u; i < count; ++i) {
            const char *msg = g_stats.logs[(start + i) % CESP_LOG_LINES];
            TextOutA(hdc, 34, 316 + (int)(i * 17u), msg, (int)strlen(msg));
        }
    }

    EndPaint(hwnd, &ps);
}

static void show_tray_menu(HWND hwnd) {
    POINT pt;
    HMENU menu = CreatePopupMenu();
    GetCursorPos(&pt);
    AppendMenuA(menu, MF_STRING, ID_MENU_OPEN, "Open Status Panel");
    AppendMenuA(menu, MF_STRING, ID_MENU_TOGGLE, g_running ? "Disconnect VPN" : "Connect VPN");
    AppendMenuA(menu, MF_SEPARATOR, 0, NULL);
    AppendMenuA(menu, MF_STRING, ID_MENU_EXIT, "Exit");
    SetForegroundWindow(hwnd);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, NULL);
    DestroyMenu(menu);
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE:
            g_font_ui   = CreateFontA(-13, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, "Segoe UI");
            g_font_bold = CreateFontA(-15, 0, 0, 0, FW_SEMIBOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, "Segoe UI");
            g_font_mono = CreateFontA(-12, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, "Consolas");
            g_br_bg     = CreateSolidBrush(CLR_BG);
            g_br_card   = CreateSolidBrush(CLR_CARD);

            g_edit_profile = CreateWindowExA(WS_EX_CLIENTEDGE, "EDIT", g_profile_path,
                                             WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                             20, 72, 260, 26, hwnd, (HMENU)ID_EDIT_PROFILE, NULL, NULL);
            g_btn_browse   = CreateWindowA("BUTTON", "...", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                           286, 72, 34, 26, hwnd, (HMENU)ID_BTN_BROWSE, NULL, NULL);
            g_btn_toggle   = CreateWindowA("BUTTON", "Connect VPN", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                           330, 70, 156, 30, hwnd, (HMENU)ID_BTN_TOGGLE, NULL, NULL);
            SendMessageA(g_edit_profile, WM_SETFONT, (WPARAM)g_font_ui, TRUE);
            SendMessageA(g_btn_browse,   WM_SETFONT, (WPARAM)g_font_ui, TRUE);
            SendMessageA(g_btn_toggle,   WM_SETFONT, (WPARAM)g_font_bold, TRUE);

            g_ico_gray  = make_status_icon(CLR_MUTED);
            g_ico_amber = make_status_icon(CLR_AMBER);
            g_ico_green = make_status_icon(CLR_GREEN);

            memset(&g_nid, 0, sizeof(g_nid));
            g_nid.cbSize           = sizeof(g_nid);
            g_nid.hWnd             = hwnd;
            g_nid.uID              = 1u;
            g_nid.uFlags           = NIF_ICON | NIF_MESSAGE | NIF_TIP;
            g_nid.uCallbackMessage = WM_TRAYICON;
            g_nid.hIcon            = g_ico_gray;
            strcpy(g_nid.szTip, "c-esp PQ VPN — DISCONNECTED");
            Shell_NotifyIconA(NIM_ADD, &g_nid);

            SetTimer(hwnd, ID_TIMER_UI, 500u, NULL);
            return 0;

        case WM_COMMAND:
            switch (LOWORD(wParam)) {
                case ID_BTN_TOGGLE:
                case ID_MENU_TOGGLE:
                    toggle_connection();
                    break;
                case ID_BTN_BROWSE:
                    browse_profile();
                    break;
                case ID_MENU_OPEN:
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                    break;
                case ID_MENU_EXIT:
                    DestroyWindow(hwnd);
                    break;
                default:
                    break;
            }
            return 0;

        case WM_TRAYICON:
            if (lParam == WM_LBUTTONDBLCLK) {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            } else if (lParam == WM_RBUTTONUP) {
                show_tray_menu(hwnd);
            }
            return 0;

        case WM_TIMER:
            if (wParam == ID_TIMER_UI && g_tun != NULL) {
                cesp_tunnel_snapshot(g_tun, &g_stats);
                update_tray_icon(g_stats.state);
                if (IsWindowVisible(hwnd)) {
                    InvalidateRect(hwnd, NULL, FALSE);
                }
            }
            return 0;

        case WM_PAINT:
            paint_window(hwnd);
            return 0;

        case WM_CLOSE:
            /* Minimize to system tray instead of dropping the VPN tunnel */
            ShowWindow(hwnd, SW_HIDE);
            return 0;

        case WM_DESTROY:
            KillTimer(hwnd, ID_TIMER_UI);
            Shell_NotifyIconA(NIM_DELETE, &g_nid);
            if (g_tun != NULL) {
                cesp_tunnel_destroy(g_tun);
                g_tun = NULL;
            }
            DeleteObject(g_font_ui);
            DeleteObject(g_font_bold);
            DeleteObject(g_font_mono);
            DeleteObject(g_br_bg);
            DeleteObject(g_br_card);
            DestroyIcon(g_ico_gray);
            DestroyIcon(g_ico_amber);
            DestroyIcon(g_ico_green);
            PostQuitMessage(0);
            return 0;

        default:
            return DefWindowProcA(hwnd, msg, wParam, lParam);
    }
}

int WINAPI WinMain(HINSTANCE hInst, HINSTANCE hPrev, LPSTR lpCmdLine, int nShowCmd) {
    WSADATA wsa;
    WNDCLASSA wc;
    MSG msg;
    (void)hPrev;

    if (lpCmdLine != NULL && lpCmdLine[0] != '\0') {
        snprintf(g_profile_path, sizeof(g_profile_path), "%s", lpCmdLine);
    }

    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
    g_tun = cesp_tunnel_create();

    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc   = wnd_proc;
    wc.hInstance     = hInst;
    wc.hCursor       = LoadCursorA(NULL, IDC_ARROW);
    wc.lpszClassName = "CesPVpnTrayClass";
    RegisterClassA(&wc);

    g_hwnd = CreateWindowExA(0, wc.lpszClassName, "c-esp Post-Quantum VPN",
                             WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                             CW_USEDEFAULT, CW_USEDEFAULT, 520, 495,
                             NULL, NULL, hInst, NULL);
    ShowWindow(g_hwnd, nShowCmd);
    UpdateWindow(g_hwnd);

    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }

    WSACleanup();
    return 0;
}

#endif /* _WIN32 */
