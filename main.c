#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "crypto.h"

#define APP_TITLE           "PASZVOR  |  Offline Encrypted Vault"
#define TIMER_IDLE_CHECK    1
#define TIMER_CLIP_CLEAR    2
#define IDLE_LIMIT_MS       (20 * 60 * 1000) // 20 minutes
#define CLIP_CLEAR_MS       (30 * 1000)      // 30 seconds

// Sleek Dark-Slate Palette
#define CLR_BG              RGB(18, 20, 24)
#define CLR_CARD            RGB(27, 31, 38)
#define CLR_INPUT           RGB(36, 41, 50)
#define CLR_TEXT            RGB(238, 241, 246)
#define CLR_MUTED           RGB(148, 157, 172)
#define CLR_ACCENT          RGB(56, 189, 248)
#define CLR_WEAK            RGB(248, 113, 113)
#define CLR_MOD             RGB(251, 191, 36)
#define CLR_STRONG          RGB(52, 211, 153)
#define CLR_VSTRONG         RGB(34, 211, 238)

// Control IDs
#define ID_LOCK_TITLE       100
#define ID_PASSKEY_EDIT     101
#define ID_PASSKEY_CONFIRM  102
#define ID_PASSKEY_BTN      103
#define ID_PASSKEY_STATUS   104
#define ID_LOCK_SUBTITLE    105
#define ID_LBL_PK1          106
#define ID_LBL_PK2          107

#define ID_SEC1_HEADER      200
#define ID_GEN_LEN_EDIT     201
#define ID_CHK_UPPER        202
#define ID_CHK_LOWER        203
#define ID_CHK_DIGITS       204
#define ID_CHK_SYMBOLS      205
#define ID_BTN_GENERATE     206
#define ID_EDIT_PASSWORD    207
#define ID_BTN_COPY_GEN     208
#define ID_LBL_STRENGTH     209
#define ID_LBL_LEN          210
#define ID_LBL_PASS         211

#define ID_SEC2_HEADER      300
#define ID_EDIT_LABEL       301
#define ID_BTN_SAVE_ENTRY   302
#define ID_LIST_VAULT       303
#define ID_BTN_COPY_SEL     304
#define ID_BTN_DEL_SEL      305
#define ID_BTN_LOCK_NOW     306
#define ID_LBL_ACCOUNT      307
#define ID_LBL_STATUSBAR    308

// Global State
static HINSTANCE g_hInst;
static HWND g_hMain;
static HFONT g_hFont, g_hFontBold, g_hFontTitle, g_hFontMono;
static HBRUSH g_brBg, g_brCard, g_brInput;

static bool g_is_unlocked = false;
static bool g_is_setup_mode = false;
static char g_session_passkey[MAX_PASS_LEN] = {0};
static int  g_strength_level = -1;

static VaultEntry g_entries[MAX_ENTRIES];
static int g_entry_count = 0;

// UI Handles
static HWND hLockTitle, hLockSubtitle, hLblPk1, hPasskeyEdit, hLblPk2, hPasskeyConfirm, hPasskeyBtn, hPasskeyStatus;
static HWND hSec1Header, hLblLen, hGenLenEdit, hChkUpper, hChkLower, hChkDigits, hChkSymbols;
static HWND hBtnGenerate, hLblPass, hEditPassword, hBtnCopyGen, hLblStrength;
static HWND hLblAccount, hEditLabel, hBtnSaveEntry;
static HWND hSec2Header, hListVault, hBtnCopySel, hBtnDelSel, hBtnLockNow, hStatusBar;

static void EnableDarkTitleBar(HWND hwnd) {
    HMODULE hDwm = LoadLibraryA("dwmapi.dll");
    if (hDwm) {
        typedef HRESULT (WINAPI *PFN_DwmSetWindowAttribute)(HWND, DWORD, LPCVOID, DWORD);
        PFN_DwmSetWindowAttribute fn = (PFN_DwmSetWindowAttribute)GetProcAddress(hDwm, "DwmSetWindowAttribute");
        if (fn) {
            BOOL dark = TRUE;
            fn(hwnd, 20, &dark, sizeof(dark)); // DWMWA_USE_IMMERSIVE_DARK_MODE
            fn(hwnd, 19, &dark, sizeof(dark)); // Older Win10 fallback
        }
        FreeLibrary(hDwm);
    }
}

static void ClearAllControls(HWND hwnd) {
    HWND child = GetWindow(hwnd, GW_CHILD);
    while (child) {
        HWND next = GetWindow(child, GW_HWNDNEXT);
        DestroyWindow(child);
        child = next;
    }
}

static void SetStatus(const char *msg) {
    if (hStatusBar) SetWindowTextA(hStatusBar, msg);
}

static void CopyTextToClipboard(HWND hwnd, const char *text) {
    if (!text || !text[0]) return;
    size_t len = strlen(text) + 1;
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, len);
    if (!hMem) return;
    char *dst = (char *)GlobalLock(hMem);
    if (dst) {
        memcpy(dst, text, len);
        GlobalUnlock(hMem);
        if (OpenClipboard(hwnd)) {
            EmptyClipboard();
            SetClipboardData(CF_TEXT, hMem);
            CloseClipboard();
            SetTimer(hwnd, TIMER_CLIP_CLEAR, CLIP_CLEAR_MS, NULL);
            SetStatus("Copied to clipboard (auto-clears in 30s).");
            return;
        }
    }
    GlobalFree(hMem);
}

static void UpdateStrengthLabel(void) {
    if (!hEditPassword || !hLblStrength) return;
    char buf[MAX_PASS_LEN] = {0};
    GetWindowTextA(hEditPassword, buf, sizeof(buf));
    if (strlen(buf) == 0) {
        g_strength_level = -1;
        SetWindowTextA(hLblStrength, "Strength: Waiting for input...");
        InvalidateRect(hLblStrength, NULL, TRUE);
        return;
    }
    g_strength_level = crypto_evaluate_strength(buf);
    const char *names[] = {
        "Strength: WEAK  (Use 12+ chars & symbols)",
        "Strength: MODERATE  (Add length or variety)",
        "Strength: STRONG  (Good protection)",
        "Strength: VERY STRONG  (High entropy)"
    };
    SetWindowTextA(hLblStrength, names[g_strength_level]);
    InvalidateRect(hLblStrength, NULL, TRUE);
}

static void RefreshVaultList(void) {
    if (!hListVault) return;
    SendMessageA(hListVault, LB_RESETCONTENT, 0, 0);
    for (int i = 0; i < g_entry_count; i++) {
        char row[160];
        snprintf(row, sizeof(row), "  %-24.24s  |  %.64s", g_entries[i].label, g_entries[i].password);
        SendMessageA(hListVault, LB_ADDSTRING, 0, (LPARAM)row);
    }
}
static void LayoutControls(HWND hwnd) {
    RECT rc;
    GetClientRect(hwnd, &rc);
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w < 300 || h < 250) return;

    if (!g_is_unlocked) {
        int card_w = (w - 60 < 440) ? (w - 60) : 440;
        int card_h = g_is_setup_mode ? 280 : 225;
        int cx = (w - card_w) / 2;
        int cy = (h - card_h) / 2;
        int pad = 28;
        int inner_w = card_w - pad * 2;

        if (hLockTitle)    MoveWindow(hLockTitle, cx + pad, cy + 20, inner_w, 28, TRUE);
        if (hLockSubtitle) MoveWindow(hLockSubtitle, cx + pad, cy + 52, inner_w, 20, TRUE);
        if (hLblPk1)       MoveWindow(hLblPk1, cx + pad, cy + 84, inner_w, 18, TRUE);
        if (hPasskeyEdit)  MoveWindow(hPasskeyEdit, cx + pad, cy + 104, inner_w, 26, TRUE);

        int btn_y = cy + 144;
        if (g_is_setup_mode) {
            if (hLblPk2)         MoveWindow(hLblPk2, cx + pad, cy + 140, inner_w, 18, TRUE);
            if (hPasskeyConfirm) MoveWindow(hPasskeyConfirm, cx + pad, cy + 160, inner_w, 26, TRUE);
            btn_y = cy + 200;
        }
        if (hPasskeyBtn)    MoveWindow(hPasskeyBtn, cx + pad, btn_y, inner_w, 32, TRUE);
        if (hPasskeyStatus) MoveWindow(hPasskeyStatus, cx + pad, btn_y + 40, inner_w, 20, TRUE);
    } else {
        int m = 16;
        int card_w = w - m * 2;
        int inner_x = m + 16;
        int inner_w = card_w - 32;

        // Top Card: Generator & Strength Checker (fixed height 172)
        int top_y = 14;
        int top_h = 172;
        if (hSec1Header)  MoveWindow(hSec1Header, inner_x, top_y + 10, inner_w, 20, TRUE);

        int row1_y = top_y + 38;
        if (hLblLen)      MoveWindow(hLblLen, inner_x, row1_y + 3, 88, 20, TRUE);
        if (hGenLenEdit)  MoveWindow(hGenLenEdit, inner_x + 90, row1_y, 44, 24, TRUE);
        if (hChkUpper)    MoveWindow(hChkUpper, inner_x + 146, row1_y + 2, 48, 20, TRUE);
        if (hChkLower)    MoveWindow(hChkLower, inner_x + 198, row1_y + 2, 48, 20, TRUE);
        if (hChkDigits)   MoveWindow(hChkDigits, inner_x + 250, row1_y + 2, 48, 20, TRUE);
        if (hChkSymbols)  MoveWindow(hChkSymbols, inner_x + 302, row1_y + 2, 52, 20, TRUE);
        if (hBtnGenerate) MoveWindow(hBtnGenerate, inner_x + inner_w - 86, row1_y - 1, 86, 26, TRUE);

        int row2_y = top_y + 72;
        if (hLblPass)      MoveWindow(hLblPass, inner_x, row2_y + 3, 68, 20, TRUE);
        if (hEditPassword) MoveWindow(hEditPassword, inner_x + 70, row2_y, inner_w - 164, 25, TRUE);
        if (hBtnCopyGen)   MoveWindow(hBtnCopyGen, inner_x + inner_w - 86, row2_y, 86, 25, TRUE);

        int row3_y = top_y + 104;
        if (hLblStrength) MoveWindow(hLblStrength, inner_x, row3_y, inner_w, 20, TRUE);

        int row4_y = top_y + 132;
        if (hLblAccount)   MoveWindow(hLblAccount, inner_x, row4_y + 3, 94, 20, TRUE);
        if (hEditLabel)    MoveWindow(hEditLabel, inner_x + 96, row4_y, inner_w - 208, 25, TRUE);
        if (hBtnSaveEntry) MoveWindow(hBtnSaveEntry, inner_x + inner_w - 104, row4_y, 104, 25, TRUE);

        // Bottom Card: Stretches dynamically with window height & width
        int bot_y = top_y + top_h + 12;
        int status_h = 22;
        int bot_h = h - bot_y - status_h - 10;
        if (bot_h < 150) bot_h = 150;

        if (hSec2Header) MoveWindow(hSec2Header, inner_x, bot_y + 10, inner_w, 20, TRUE);

        int btn_y = bot_y + bot_h - 40;
        int list_y = bot_y + 36;
        int list_h = btn_y - list_y - 10;
        if (list_h < 60) list_h = 60;

        if (hListVault)  MoveWindow(hListVault, inner_x, list_y, inner_w, list_h, TRUE);
        if (hBtnCopySel) MoveWindow(hBtnCopySel, inner_x, btn_y, 155, 28, TRUE);
        if (hBtnDelSel)  MoveWindow(hBtnDelSel, inner_x + 165, btn_y, 125, 28, TRUE);
        if (hBtnLockNow) MoveWindow(hBtnLockNow, inner_x + inner_w - 104, btn_y, 104, 28, TRUE);

        if (hStatusBar)  MoveWindow(hStatusBar, m, h - status_h - 4, card_w, status_h, TRUE);
    }
    InvalidateRect(hwnd, NULL, TRUE);
}

static void BuildLockScreen(HWND hwnd) {
    ClearAllControls(hwnd);
    g_is_unlocked = false;
    g_is_setup_mode = !crypto_master_exists();

    hLockTitle = CreateWindowA("STATIC",
        g_is_setup_mode ? "PASZVOR  |  Create Master Passkey" : "PASZVOR  |  Vault Locked",
        WS_VISIBLE | WS_CHILD | SS_CENTER, 0, 0, 10, 10, hwnd, (HMENU)ID_LOCK_TITLE, g_hInst, NULL);

    hLockSubtitle = CreateWindowA("STATIC",
        g_is_setup_mode ? "Set a Master Passkey (min 4 chars) to encrypt your local vault"
                        : "Enter your Master Passkey to decrypt your saved passwords",
        WS_VISIBLE | WS_CHILD | SS_CENTER, 0, 0, 10, 10, hwnd, (HMENU)ID_LOCK_SUBTITLE, g_hInst, NULL);

    hLblPk1 = CreateWindowA("STATIC", "Master Passkey", WS_VISIBLE | WS_CHILD,
        0, 0, 10, 10, hwnd, (HMENU)ID_LBL_PK1, g_hInst, NULL);
    hPasskeyEdit = CreateWindowExA(0, "EDIT", "",
        WS_VISIBLE | WS_CHILD | WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
        0, 0, 10, 10, hwnd, (HMENU)ID_PASSKEY_EDIT, g_hInst, NULL);

    if (g_is_setup_mode) {
        hLblPk2 = CreateWindowA("STATIC", "Confirm Master Passkey", WS_VISIBLE | WS_CHILD,
            0, 0, 10, 10, hwnd, (HMENU)ID_LBL_PK2, g_hInst, NULL);
        hPasskeyConfirm = CreateWindowExA(0, "EDIT", "",
            WS_VISIBLE | WS_CHILD | WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
            0, 0, 10, 10, hwnd, (HMENU)ID_PASSKEY_CONFIRM, g_hInst, NULL);
    } else {
        hLblPk2 = NULL;
        hPasskeyConfirm = NULL;
    }

    hPasskeyBtn = CreateWindowA("BUTTON",
        g_is_setup_mode ? "Create Passkey && Open Vault" : "Unlock Vault",
        WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_DEFPUSHBUTTON,
        0, 0, 10, 10, hwnd, (HMENU)ID_PASSKEY_BTN, g_hInst, NULL);

    hPasskeyStatus = CreateWindowA("STATIC", "",
        WS_VISIBLE | WS_CHILD | SS_CENTER, 0, 0, 10, 10, hwnd, (HMENU)ID_PASSKEY_STATUS, g_hInst, NULL);

    HWND child = GetWindow(hwnd, GW_CHILD);
    while (child) {
        SendMessage(child, WM_SETFONT, (WPARAM)g_hFont, TRUE);
        child = GetWindow(child, GW_HWNDNEXT);
    }
    SendMessage(hLockTitle, WM_SETFONT, (WPARAM)g_hFontTitle, TRUE);
    SendMessage(hPasskeyBtn, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);

    LayoutControls(hwnd);
    SetFocus(hPasskeyEdit);
}

static void BuildVaultScreen(HWND hwnd) {
    ClearAllControls(hwnd);
    g_is_unlocked = true;
    g_strength_level = -1;

    hSec1Header = CreateWindowA("STATIC", "PASSWORD GENERATOR  &  STRENGTH CHECKER",
        WS_VISIBLE | WS_CHILD, 0, 0, 10, 10, hwnd, (HMENU)ID_SEC1_HEADER, g_hInst, NULL);

    hLblLen = CreateWindowA("STATIC", "Length (8-64):", WS_VISIBLE | WS_CHILD,
        0, 0, 10, 10, hwnd, (HMENU)ID_LBL_LEN, g_hInst, NULL);
    hGenLenEdit = CreateWindowExA(0, "EDIT", "16",
        WS_VISIBLE | WS_CHILD | WS_BORDER | WS_TABSTOP | ES_NUMBER | ES_CENTER,
        0, 0, 10, 10, hwnd, (HMENU)ID_GEN_LEN_EDIT, g_hInst, NULL);

    hChkUpper = CreateWindowA("BUTTON", "A-Z", WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 10, 10, hwnd, (HMENU)ID_CHK_UPPER, g_hInst, NULL);
    hChkLower = CreateWindowA("BUTTON", "a-z", WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 10, 10, hwnd, (HMENU)ID_CHK_LOWER, g_hInst, NULL);
    hChkDigits = CreateWindowA("BUTTON", "0-9", WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 10, 10, hwnd, (HMENU)ID_CHK_DIGITS, g_hInst, NULL);
    hChkSymbols = CreateWindowA("BUTTON", "!@#", WS_VISIBLE | WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX,
        0, 0, 10, 10, hwnd, (HMENU)ID_CHK_SYMBOLS, g_hInst, NULL);

    SendMessage(hChkUpper, BM_SETCHECK, BST_CHECKED, 0);
    SendMessage(hChkLower, BM_SETCHECK, BST_CHECKED, 0);
    SendMessage(hChkDigits, BM_SETCHECK, BST_CHECKED, 0);
    SendMessage(hChkSymbols, BM_SETCHECK, BST_CHECKED, 0);

    hBtnGenerate = CreateWindowA("BUTTON", "Generate", WS_VISIBLE | WS_CHILD | WS_TABSTOP,
        0, 0, 10, 10, hwnd, (HMENU)ID_BTN_GENERATE, g_hInst, NULL);

    hLblPass = CreateWindowA("STATIC", "Password:", WS_VISIBLE | WS_CHILD,
        0, 0, 10, 10, hwnd, (HMENU)ID_LBL_PASS, g_hInst, NULL);
    hEditPassword = CreateWindowExA(0, "EDIT", "",
        WS_VISIBLE | WS_CHILD | WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
        0, 0, 10, 10, hwnd, (HMENU)ID_EDIT_PASSWORD, g_hInst, NULL);
    SendMessageA(hEditPassword, EM_LIMITTEXT, MAX_PASS_LEN - 1, 0);

    hBtnCopyGen = CreateWindowA("BUTTON", "Copy", WS_VISIBLE | WS_CHILD | WS_TABSTOP,
        0, 0, 10, 10, hwnd, (HMENU)ID_BTN_COPY_GEN, g_hInst, NULL);

    hLblStrength = CreateWindowA("STATIC", "Strength: Waiting for input...", WS_VISIBLE | WS_CHILD,
        0, 0, 10, 10, hwnd, (HMENU)ID_LBL_STRENGTH, g_hInst, NULL);

    hLblAccount = CreateWindowA("STATIC", "Account Label:", WS_VISIBLE | WS_CHILD,
        0, 0, 10, 10, hwnd, (HMENU)ID_LBL_ACCOUNT, g_hInst, NULL);
    hEditLabel = CreateWindowExA(0, "EDIT", "",
        WS_VISIBLE | WS_CHILD | WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
        0, 0, 10, 10, hwnd, (HMENU)ID_EDIT_LABEL, g_hInst, NULL);
    SendMessageA(hEditLabel, EM_LIMITTEXT, MAX_LABEL_LEN - 1, 0);

    hBtnSaveEntry = CreateWindowA("BUTTON", "Save to Vault", WS_VISIBLE | WS_CHILD | WS_TABSTOP,
        0, 0, 10, 10, hwnd, (HMENU)ID_BTN_SAVE_ENTRY, g_hInst, NULL);

    hSec2Header = CreateWindowA("STATIC", "ENCRYPTED VAULT  (AUTO-LOCKS AFTER 20M IDLE)",
        WS_VISIBLE | WS_CHILD, 0, 0, 10, 10, hwnd, (HMENU)ID_SEC2_HEADER, g_hInst, NULL);

    hListVault = CreateWindowExA(0, "LISTBOX", "",
        WS_VISIBLE | WS_CHILD | WS_BORDER | WS_TABSTOP | LBS_NOTIFY | WS_VSCROLL | LBS_NOINTEGRALHEIGHT,
        0, 0, 10, 10, hwnd, (HMENU)ID_LIST_VAULT, g_hInst, NULL);

    hBtnCopySel = CreateWindowA("BUTTON", "Copy Selected", WS_VISIBLE | WS_CHILD | WS_TABSTOP,
        0, 0, 10, 10, hwnd, (HMENU)ID_BTN_COPY_SEL, g_hInst, NULL);
    hBtnDelSel = CreateWindowA("BUTTON", "Delete Selected", WS_VISIBLE | WS_CHILD | WS_TABSTOP,
        0, 0, 10, 10, hwnd, (HMENU)ID_BTN_DEL_SEL, g_hInst, NULL);
    hBtnLockNow = CreateWindowA("BUTTON", "Lock Vault", WS_VISIBLE | WS_CHILD | WS_TABSTOP,
        0, 0, 10, 10, hwnd, (HMENU)ID_BTN_LOCK_NOW, g_hInst, NULL);

    hStatusBar = CreateWindowA("STATIC", "Vault unlocked. AES-256-CBC local encryption active.",
        WS_VISIBLE | WS_CHILD, 0, 0, 10, 10, hwnd, (HMENU)ID_LBL_STATUSBAR, g_hInst, NULL);

    HWND child = GetWindow(hwnd, GW_CHILD);
    while (child) {
        SendMessage(child, WM_SETFONT, (WPARAM)g_hFont, TRUE);
        child = GetWindow(child, GW_HWNDNEXT);
    }
    SendMessage(hSec1Header, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);
    SendMessage(hSec2Header, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);
    SendMessage(hLblStrength, WM_SETFONT, (WPARAM)g_hFontBold, TRUE);
    SendMessage(hEditPassword, WM_SETFONT, (WPARAM)g_hFontMono, TRUE);
    SendMessage(hListVault, WM_SETFONT, (WPARAM)g_hFontMono, TRUE);

    LayoutControls(hwnd);
    RefreshVaultList();
}

static void LockVaultNow(HWND hwnd) {
    SecureZeroMemory(g_session_passkey, sizeof(g_session_passkey));
    SecureZeroMemory(g_entries, sizeof(g_entries));
    g_entry_count = 0;
    BuildLockScreen(hwnd);
}

static void HandlePasskeySubmit(HWND hwnd) {
    char pass[MAX_PASS_LEN] = {0};
    GetWindowTextA(hPasskeyEdit, pass, sizeof(pass));

    if (g_is_setup_mode) {
        char confirm[MAX_PASS_LEN] = {0};
        GetWindowTextA(hPasskeyConfirm, confirm, sizeof(confirm));

        if (strlen(pass) < 4) {
            SetWindowTextA(hPasskeyStatus, "Passkey must be at least 4 characters.");
            SecureZeroMemory(pass, sizeof(pass));
            SecureZeroMemory(confirm, sizeof(confirm));
            return;
        }
        if (strcmp(pass, confirm) != 0) {
            SetWindowTextA(hPasskeyStatus, "Passkeys do not match. Try again.");
            SecureZeroMemory(pass, sizeof(pass));
            SecureZeroMemory(confirm, sizeof(confirm));
            return;
        }
        if (!crypto_save_master(pass)) {
            SetWindowTextA(hPasskeyStatus, "Error: Could not write master.key.");
            SecureZeroMemory(pass, sizeof(pass));
            SecureZeroMemory(confirm, sizeof(confirm));
            return;
        }
        strcpy(g_session_passkey, pass);
        g_entry_count = 0;
        crypto_save_vault(g_session_passkey, g_entries, g_entry_count);

        SecureZeroMemory(pass, sizeof(pass));
        SecureZeroMemory(confirm, sizeof(confirm));
        BuildVaultScreen(hwnd);
    } else {
        if (!crypto_verify_master(pass)) {
            SetWindowTextA(hPasskeyStatus, "Incorrect Master Passkey.");
            SetWindowTextA(hPasskeyEdit, "");
            SecureZeroMemory(pass, sizeof(pass));
            return;
        }
        int loaded = crypto_load_vault(pass, g_entries, MAX_ENTRIES);
        if (loaded < 0) {
            SetWindowTextA(hPasskeyStatus, "Error decrypting vault.dat.");
            SecureZeroMemory(pass, sizeof(pass));
            return;
        }
        g_entry_count = loaded;
        strcpy(g_session_passkey, pass);
        SecureZeroMemory(pass, sizeof(pass));
        BuildVaultScreen(hwnd);
    }
}
static void DrawRoundedCard(HDC hdc, RECT r, COLORREF fill, COLORREF border) {
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = CreatePen(PS_SOLID, 1, border);
    HGDIOBJ oldBr = SelectObject(hdc, br);
    HGDIOBJ oldPen = SelectObject(hdc, pen);
    RoundRect(hdc, r.left, r.top, r.right, r.bottom, 12, 12);
    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(br);
    DeleteObject(pen);
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            EnableDarkTitleBar(hwnd);
            g_brBg    = CreateSolidBrush(CLR_BG);
            g_brCard  = CreateSolidBrush(CLR_CARD);
            g_brInput = CreateSolidBrush(CLR_INPUT);

            g_hFont = CreateFontA(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "Segoe UI");
            g_hFontBold = CreateFontA(15, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "Segoe UI");
            g_hFontTitle = CreateFontA(20, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, "Segoe UI");
            g_hFontMono = CreateFontA(16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, "Consolas");

            BuildLockScreen(hwnd);
            SetTimer(hwnd, TIMER_IDLE_CHECK, 1000, NULL);
            return 0;
        }

        case WM_GETMINMAXINFO: {
            MINMAXINFO *mmi = (MINMAXINFO *)lParam;
            mmi->ptMinTrackSize.x = 540;
            mmi->ptMinTrackSize.y = 490;
            return 0;
        }

        case WM_SIZE: {
            LayoutControls(hwnd);
            return 0;
        }

        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc;
            GetClientRect(hwnd, &rc);
            FillRect(hdc, &rc, g_brBg);

            int w = rc.right - rc.left;
            int h = rc.bottom - rc.top;
            COLORREF border = RGB(45, 52, 64);

            if (!g_is_unlocked) {
                int card_w = (w - 60 < 440) ? (w - 60) : 440;
                int card_h = g_is_setup_mode ? 280 : 225;
                int cx = (w - card_w) / 2;
                int cy = (h - card_h) / 2;
                RECT card = { cx, cy, cx + card_w, cy + card_h };
                DrawRoundedCard(hdc, card, CLR_CARD, border);
            } else {
                int m = 16;
                RECT topCard = { m, 14, w - m, 186 };
                DrawRoundedCard(hdc, topCard, CLR_CARD, border);

                int bot_y = 198;
                int bot_h = h - bot_y - 32;
                if (bot_h < 150) bot_h = 150;
                RECT botCard = { m, bot_y, w - m, bot_y + bot_h };
                DrawRoundedCard(hdc, botCard, CLR_CARD, border);
            }
            EndPaint(hwnd, &ps);
            return 0;
        }

        case WM_TIMER: {
            if (wParam == TIMER_IDLE_CHECK && g_is_unlocked) {
                LASTINPUTINFO lii;
                lii.cbSize = sizeof(LASTINPUTINFO);
                if (GetLastInputInfo(&lii)) {
                    DWORD idle_ms = GetTickCount() - lii.dwTime;
                    if (idle_ms >= IDLE_LIMIT_MS) {
                        LockVaultNow(hwnd);
                        SetWindowTextA(hPasskeyStatus, "Vault auto-locked after 20 minutes of inactivity.");
                    }
                }
            } else if (wParam == TIMER_CLIP_CLEAR) {
                KillTimer(hwnd, TIMER_CLIP_CLEAR);
                if (OpenClipboard(hwnd)) {
                    EmptyClipboard();
                    CloseClipboard();
                }
                SetStatus("Clipboard automatically cleared for security.");
            }
            return 0;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);

            if (id == ID_PASSKEY_BTN && code == BN_CLICKED) {
                HandlePasskeySubmit(hwnd);
            } else if (id == ID_EDIT_PASSWORD && code == EN_CHANGE) {
                UpdateStrengthLabel();
            } else if (id == ID_BTN_GENERATE && code == BN_CLICKED) {
                char len_str[16] = {0};
                GetWindowTextA(hGenLenEdit, len_str, sizeof(len_str));
                int len = atoi(len_str);
                if (len < 8)  { len = 8;  SetWindowTextA(hGenLenEdit, "8"); }
                if (len > 64) { len = 64; SetWindowTextA(hGenLenEdit, "64"); }

                bool u = (SendMessage(hChkUpper, BM_GETCHECK, 0, 0) == BST_CHECKED);
                bool l = (SendMessage(hChkLower, BM_GETCHECK, 0, 0) == BST_CHECKED);
                bool d = (SendMessage(hChkDigits, BM_GETCHECK, 0, 0) == BST_CHECKED);
                bool s = (SendMessage(hChkSymbols, BM_GETCHECK, 0, 0) == BST_CHECKED);

                if (!u && !l && !d && !s) {
                    SetStatus("Select at least one character set (A-Z, a-z, 0-9, or !@#).");
                    return 0;
                }
                char gen[MAX_PASS_LEN] = {0};
                if (crypto_generate_password(gen, len, u, l, d, s)) {
                    SetWindowTextA(hEditPassword, gen);
                    UpdateStrengthLabel();
                    SetStatus("Generated cryptographically secure password.");
                    SecureZeroMemory(gen, sizeof(gen));
                }
            } else if (id == ID_BTN_COPY_GEN && code == BN_CLICKED) {
                char pass[MAX_PASS_LEN] = {0};
                GetWindowTextA(hEditPassword, pass, sizeof(pass));
                if (strlen(pass) > 0) {
                    CopyTextToClipboard(hwnd, pass);
                    SecureZeroMemory(pass, sizeof(pass));
                }
            } else if (id == ID_BTN_SAVE_ENTRY && code == BN_CLICKED) {
                if (g_entry_count >= MAX_ENTRIES) {
                    SetStatus("Vault is full (maximum 128 entries).");
                    return 0;
                }
                char label[MAX_LABEL_LEN] = {0};
                char pass[MAX_PASS_LEN] = {0};
                GetWindowTextA(hEditLabel, label, sizeof(label));
                GetWindowTextA(hEditPassword, pass, sizeof(pass));

                if (strlen(label) == 0 || strlen(pass) == 0) {
                    SetStatus("Enter both an Account Label and a Password before saving.");
                    SecureZeroMemory(pass, sizeof(pass));
                    return 0;
                }
                strcpy(g_entries[g_entry_count].label, label);
                strcpy(g_entries[g_entry_count].password, pass);
                g_entry_count++;

                if (crypto_save_vault(g_session_passkey, g_entries, g_entry_count)) {
                    SetWindowTextA(hEditLabel, "");
                    SetWindowTextA(hEditPassword, "");
                    UpdateStrengthLabel();
                    RefreshVaultList();
                    SetStatus("Encrypted entry saved safely to vault.dat.");
                } else {
                    g_entry_count--;
                    SetStatus("Error: Failed to save encrypted vault.dat.");
                }
                SecureZeroMemory(pass, sizeof(pass));
            } else if ((id == ID_BTN_COPY_SEL && code == BN_CLICKED) ||
                       (id == ID_LIST_VAULT && code == LBN_DBLCLK)) {
                int sel = (int)SendMessageA(hListVault, LB_GETCURSEL, 0, 0);
                if (sel >= 0 && sel < g_entry_count) {
                    CopyTextToClipboard(hwnd, g_entries[sel].password);
                }
            } else if (id == ID_BTN_DEL_SEL && code == BN_CLICKED) {
                int sel = (int)SendMessageA(hListVault, LB_GETCURSEL, 0, 0);
                if (sel >= 0 && sel < g_entry_count) {
                    for (int i = sel; i < g_entry_count - 1; i++) {
                        g_entries[i] = g_entries[i + 1];
                    }
                    SecureZeroMemory(&g_entries[g_entry_count - 1], sizeof(VaultEntry));
                    g_entry_count--;
                    crypto_save_vault(g_session_passkey, g_entries, g_entry_count);
                    RefreshVaultList();
                    SetStatus("Entry deleted and vault.dat re-encrypted.");
                }
            } else if (id == ID_BTN_LOCK_NOW && code == BN_CLICKED) {
                LockVaultNow(hwnd);
            }
            return 0;
        }

        case WM_CTLCOLORSTATIC: {
            HDC hdc = (HDC)wParam;
            HWND ctrl = (HWND)lParam;
            int id = GetDlgCtrlID(ctrl);
            SetBkMode(hdc, TRANSPARENT);

            if (id == ID_LBL_STATUSBAR) {
                SetTextColor(hdc, CLR_MUTED);
                return (LRESULT)g_brBg;
            }
            if (id == ID_SEC1_HEADER || id == ID_SEC2_HEADER || id == ID_LOCK_TITLE) {
                SetTextColor(hdc, CLR_ACCENT);
            } else if (id == ID_PASSKEY_STATUS) {
                SetTextColor(hdc, CLR_WEAK);
            } else if (id == ID_LBL_STRENGTH) {
                COLORREF c = CLR_MUTED;
                if (g_strength_level == 0) c = CLR_WEAK;
                else if (g_strength_level == 1) c = CLR_MOD;
                else if (g_strength_level == 2) c = CLR_STRONG;
                else if (g_strength_level == 3) c = CLR_VSTRONG;
                SetTextColor(hdc, c);
            } else if (id == ID_LOCK_SUBTITLE || id == ID_LBL_PK1 || id == ID_LBL_PK2) {
                SetTextColor(hdc, CLR_MUTED);
            } else {
                SetTextColor(hdc, CLR_TEXT);
            }
            return (LRESULT)g_brCard;
        }

        case WM_CTLCOLOREDIT:
        case WM_CTLCOLORLISTBOX: {
            HDC hdc = (HDC)wParam;
            SetTextColor(hdc, CLR_TEXT);
            SetBkColor(hdc, CLR_INPUT);
            return (LRESULT)g_brInput;
        }

        case WM_DESTROY: {
            KillTimer(hwnd, TIMER_IDLE_CHECK);
            KillTimer(hwnd, TIMER_CLIP_CLEAR);
            SecureZeroMemory(g_session_passkey, sizeof(g_session_passkey));
            SecureZeroMemory(g_entries, sizeof(g_entries));
            if (g_hFont) DeleteObject(g_hFont);
            if (g_hFontBold) DeleteObject(g_hFontBold);
            if (g_hFontTitle) DeleteObject(g_hFontTitle);
            if (g_hFontMono) DeleteObject(g_hFontMono);
            if (g_brBg) DeleteObject(g_brBg);
            if (g_brCard) DeleteObject(g_brCard);
            if (g_brInput) DeleteObject(g_brInput);
            PostQuitMessage(0);
            return 0;
        }
    }
    return DefWindowProcA(hwnd, msg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    (void)lpCmdLine;
    g_hInst = hInstance;

    INITCOMMONCONTROLSEX icc = { sizeof(INITCOMMONCONTROLSEX), ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSA wc = {0};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hbrBackground = NULL;
    wc.lpszClassName = "PASZVOR_WindowClass";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hIcon = LoadIconA(hInstance, MAKEINTRESOURCEA(1));

    if (!RegisterClassA(&wc)) return 1;

    g_hMain = CreateWindowA(
        "PASZVOR_WindowClass", APP_TITLE,
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 580, 520,
        NULL, NULL, hInstance, NULL
    );

    if (!g_hMain) return 1;

    ShowWindow(g_hMain, nCmdShow);
    UpdateWindow(g_hMain);

    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0)) {
        if (!IsDialogMessageA(g_hMain, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        }
    }
    return (int)msg.wParam;
}

