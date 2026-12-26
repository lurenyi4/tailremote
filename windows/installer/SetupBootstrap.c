#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include "LzmaBcj.h"
#include "TarUnpack.h"

#define PAYLOAD_RES_ID 201

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

#ifndef BCRYPT_USE_SYSTEM_PREFERRED_RNG
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 0x00000002
#endif

#ifndef SDDL_REVISION_1
#define SDDL_REVISION_1 1
#endif

#if defined(_MSC_VER) && defined(_M_X64)
/* Provides a Load Configuration Directory in this /NODEFAULTLIB image so /DEPENDENTLOADFLAG:0x800 takes effect. */
const IMAGE_LOAD_CONFIG_DIRECTORY _load_config_used = {
    sizeof(IMAGE_LOAD_CONFIG_DIRECTORY)
};
#endif

/* Minimal CRT-free memory helpers */
#pragma function(memset)
void *memset(void *dst, int val, size_t len) {
    unsigned char *p = (unsigned char *)dst;
    while (len--) *p++ = (unsigned char)val;
    return dst;
}

#pragma function(memcpy)
void *memcpy(void *dst, const void *src, size_t len) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    while (len--) *d++ = *s++;
    return dst;
}

static size_t wlen(const wchar_t *s) {
    size_t n = 0;
    while (s[n]) ++n;
    return n;
}

static int wcat_checked(wchar_t *dst, size_t cap, const wchar_t *src) {
    size_t d = wlen(dst);
    size_t i = 0;
    while (src[i]) {
        if (d + 1 >= cap) return 0;
        dst[d++] = src[i++];
    }
    dst[d] = 0;
    return 1;
}

static int wcat_quoted(wchar_t *dst, size_t cap, const wchar_t *arg) {
    size_t d = wlen(dst);
    if (d + 1 >= cap) return 0;
    dst[d++] = L'"';
    for (size_t i = 0; arg[i]; ++i) {
        size_t bs = 0;
        while (arg[i] == L'\\') {
            ++bs;
            ++i;
        }
        if (arg[i] == 0) {
            for (size_t k = 0; k < bs * 2; ++k) {
                if (d + 1 >= cap) return 0;
                dst[d++] = L'\\';
            }
            break;
        } else if (arg[i] == L'"') {
            for (size_t k = 0; k < bs * 2 + 1; ++k) {
                if (d + 1 >= cap) return 0;
                dst[d++] = L'\\';
            }
            if (d + 1 >= cap) return 0;
            dst[d++] = L'"';
        } else {
            for (size_t k = 0; k < bs; ++k) {
                if (d + 1 >= cap) return 0;
                dst[d++] = L'\\';
            }
            if (d + 1 >= cap) return 0;
            dst[d++] = arg[i];
        }
    }
    if (d + 2 >= cap) return 0;
    dst[d++] = L'"';
    dst[d] = 0;
    return 1;
}

static void harden_dll_search_path(void) {
    typedef BOOL (WINAPI *PFN_SetDefaultDllDirectories)(DWORD);
    typedef BOOL (WINAPI *PFN_SetDllDirectoryW)(LPCWSTR);
    HMODULE hKernel32 = GetModuleHandleW(L"kernel32.dll");
    if (!hKernel32) return;
    PFN_SetDefaultDllDirectories pSetDefaultDllDirectories =
        (PFN_SetDefaultDllDirectories)GetProcAddress(hKernel32, "SetDefaultDllDirectories");
    if (pSetDefaultDllDirectories) {
        pSetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    PFN_SetDllDirectoryW pSetDllDirectoryW =
        (PFN_SetDllDirectoryW)GetProcAddress(hKernel32, "SetDllDirectoryW");
    if (pSetDllDirectoryW) {
        pSetDllDirectoryW(L"");
    }
}

typedef LONG (WINAPI *PFN_BCryptGenRandom)(PVOID, PUCHAR, ULONG, ULONG);

static int generate_csprng_hex128(PFN_BCryptGenRandom pBCryptGenRandom, wchar_t *out, size_t outCap) {
    static const wchar_t kHex[] = L"0123456789abcdef";
    unsigned char raw[16];
    if (!pBCryptGenRandom || outCap < 33) return 0;
    if (pBCryptGenRandom(NULL, raw, (ULONG)sizeof(raw), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return 0;
    }
    for (size_t i = 0; i < sizeof(raw); ++i) {
        out[i * 2] = kHex[raw[i] >> 4];
        out[i * 2 + 1] = kHex[raw[i] & 0x0Fu];
    }
    out[32] = 0;
    return 1;
}

static int is_process_elevated_or_system(HMODULE hAdvapi) {
    typedef BOOL (WINAPI *PFN_OpenProcessToken)(HANDLE, DWORD, PHANDLE);
    typedef BOOL (WINAPI *PFN_GetTokenInformation)(HANDLE, TOKEN_INFORMATION_CLASS, LPVOID, DWORD, PDWORD);
    PFN_OpenProcessToken pOpenProcessToken =
        (PFN_OpenProcessToken)GetProcAddress(hAdvapi, "OpenProcessToken");
    PFN_GetTokenInformation pGetTokenInformation =
        (PFN_GetTokenInformation)GetProcAddress(hAdvapi, "GetTokenInformation");
    if (!pOpenProcessToken || !pGetTokenInformation) {
        return 1; /* Fail safe to admin+SYSTEM-only DACL */
    }
    HANDLE tok = NULL;
    if (!pOpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        return 1;
    }
    TOKEN_ELEVATION elev;
    memset(&elev, 0, sizeof(elev));
    DWORD sz = sizeof(elev);
    int elevated = 1;
    if (pGetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &sz)) {
        elevated = (elev.TokenIsElevated != 0) ? 1 : 0;
    }
    CloseHandle(tok);
    return elevated;
}

static int verify_created_stage_dir(const wchar_t *dirPath) {
    HANDLE h = CreateFileW(dirPath, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION info;
    memset(&info, 0, sizeof(info));
    int ok = GetFileInformationByHandle(h, &info) &&
             (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
             (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    CloseHandle(h);
    return ok;
}

static int create_protected_stage_dir(const wchar_t *tmpBase, wchar_t *stageDirOut, size_t stageDirCap) {
    typedef BOOL (WINAPI *PFN_ConvertStringSecurityDescriptorToSecurityDescriptorW)(
        LPCWSTR, DWORD, PSECURITY_DESCRIPTOR *, PULONG);

    HMODULE hBcrypt = LoadLibraryExW(L"bcrypt.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!hBcrypt) return 0;
    PFN_BCryptGenRandom pBCryptGenRandom =
        (PFN_BCryptGenRandom)GetProcAddress(hBcrypt, "BCryptGenRandom");
    if (!pBCryptGenRandom) {
        FreeLibrary(hBcrypt);
        return 0;
    }

    HMODULE hAdvapi = LoadLibraryExW(L"advapi32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!hAdvapi) {
        FreeLibrary(hBcrypt);
        return 0;
    }
    PFN_ConvertStringSecurityDescriptorToSecurityDescriptorW pConvertSddl =
        (PFN_ConvertStringSecurityDescriptorToSecurityDescriptorW)GetProcAddress(
            hAdvapi, "ConvertStringSecurityDescriptorToSecurityDescriptorW");
    if (!pConvertSddl) {
        FreeLibrary(hAdvapi);
        FreeLibrary(hBcrypt);
        return 0;
    }

    const int elevated = is_process_elevated_or_system(hAdvapi);
    const wchar_t *sddl = elevated
        ? L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
        : L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;OW)";

    PSECURITY_DESCRIPTOR sd = NULL;
    if (!pConvertSddl(sddl, SDDL_REVISION_1, &sd, NULL) || !sd) {
        FreeLibrary(hAdvapi);
        FreeLibrary(hBcrypt);
        return 0;
    }

    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    int createdDir = 0;
    wchar_t hexNonce[33];
    for (int attempt = 0; attempt < 32; ++attempt) {
        if (!generate_csprng_hex128(pBCryptGenRandom, hexNonce, 33)) {
            break;
        }
        stageDirOut[0] = 0;
        if (!wcat_checked(stageDirOut, stageDirCap, tmpBase) ||
            !wcat_checked(stageDirOut, stageDirCap, L"TailRemote-setup-") ||
            !wcat_checked(stageDirOut, stageDirCap, hexNonce)) {
            break;
        }
        if (CreateDirectoryW(stageDirOut, &sa)) {
            if (verify_created_stage_dir(stageDirOut)) {
                createdDir = 1;
            } else {
                RemoveDirectoryW(stageDirOut);
            }
            break;
        }
        if (GetLastError() != ERROR_ALREADY_EXISTS) break;
    }

    LocalFree(sd);
    FreeLibrary(hAdvapi);
    FreeLibrary(hBcrypt);
    return createdDir;
}

static int is_silent_cmdline(const wchar_t *cmd) {
    if (!cmd) return 0;
    for (const wchar_t *p = cmd; *p; ++p) {
        if (*p == L'/' || *p == L'-') {
            const wchar_t *q = p + 1;
            if ((q[0] == L'S' || q[0] == L's') && (q[1] == 0 || q[1] == L' ')) return 1;
            if ((q[0] == L'Q' || q[0] == L'q') && (q[1] == 0 || q[1] == L' ')) return 1;
            if ((q[0] == L'V' || q[0] == L'v') && (q[1] == L'E' || q[1] == L'e') &&
                (q[2] == L'R' || q[2] == L'r') && (q[3] == L'Y' || q[3] == L'y')) return 1;
            if ((q[0] == L'-') && (q[1] == L's' || q[1] == L'S') &&
                (q[2] == L'i' || q[2] == L'I') && (q[3] == L'l' || q[3] == L'L')) return 1;
            if ((q[0] == L'S' || q[0] == L's') && (q[1] == L'I' || q[1] == L'i') &&
                (q[2] == L'L' || q[2] == L'l') && (q[3] == L'E' || q[3] == L'e')) return 1;
            if ((q[0] == L'Q' || q[0] == L'q') && (q[1] == L'U' || q[1] == L'u') &&
                (q[2] == L'I' || q[2] == L'i') && (q[3] == L'E' || q[3] == L'e')) return 1;
        }
    }
    return 0;
}

static const wchar_t *skip_argv0(const wchar_t *cmd) {
    if (!cmd) return L"";
    while (*cmd == L' ' || *cmd == L'\t') ++cmd;
    if (*cmd == L'"') {
        ++cmd;
        while (*cmd && *cmd != L'"') ++cmd;
        if (*cmd == L'"') ++cmd;
    } else {
        while (*cmd && *cmd != L' ' && *cmd != L'\t') ++cmd;
    }
    while (*cmd == L' ' || *cmd == L'\t') ++cmd;
    return cmd;
}

static void fail_msg(const wchar_t *msg, int silent) {
    if (!silent) MessageBoxW(NULL, msg, L"TailRemote Setup", MB_OK | MB_ICONERROR);
}

static void remove_tree(const wchar_t *dir) {
    DWORD dirAttr = GetFileAttributesW(dir);
    if (dirAttr == INVALID_FILE_ATTRIBUTES) return;
    if (dirAttr & FILE_ATTRIBUTE_REPARSE_POINT) {
        RemoveDirectoryW(dir);
        return;
    }
    HANDLE heap = GetProcessHeap();
    wchar_t *pattern = (wchar_t *)HeapAlloc(heap, 0, 1024 * sizeof(wchar_t));
    wchar_t *child = (wchar_t *)HeapAlloc(heap, 0, 1024 * sizeof(wchar_t));
    if (!pattern || !child) {
        if (pattern) HeapFree(heap, 0, pattern);
        if (child) HeapFree(heap, 0, child);
        return;
    }
    pattern[0] = 0;
    if (wcat_checked(pattern, 1024, dir) && wcat_checked(pattern, 1024, L"\\*")) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(pattern, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if ((fd.cFileName[0] == L'.' && fd.cFileName[1] == 0) ||
                    (fd.cFileName[0] == L'.' && fd.cFileName[1] == L'.' && fd.cFileName[2] == 0)) {
                    continue;
                }
                child[0] = 0;
                if (!wcat_checked(child, 1024, dir) || !wcat_checked(child, 1024, L"\\") ||
                    !wcat_checked(child, 1024, fd.cFileName)) {
                    continue;
                }
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                    if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                        RemoveDirectoryW(child);
                    } else {
                        remove_tree(child);
                    }
                } else {
                    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                        SetFileAttributesW(child, FILE_ATTRIBUTE_NORMAL);
                    }
                    DeleteFileW(child);
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    HeapFree(heap, 0, child);
    HeapFree(heap, 0, pattern);
    SetFileAttributesW(dir, FILE_ATTRIBUTE_NORMAL);
    RemoveDirectoryW(dir);
}

void WINAPI wWinMainCRTStartup(void) {
    harden_dll_search_path();

    const wchar_t *fullCmd = GetCommandLineW();
    const wchar_t *extraArgs = skip_argv0(fullCmd);
    int silent = is_silent_cmdline(extraArgs);

    static wchar_t selfSetupExe[MAX_PATH];
    DWORD selfLen = GetModuleFileNameW(NULL, selfSetupExe, MAX_PATH);
    if (selfLen == 0 || selfLen >= MAX_PATH) {
        fail_msg(L"Could not resolve installer executable path.", silent);
        ExitProcess(1);
    }

    HRSRC res = FindResourceW(NULL, MAKEINTRESOURCEW(PAYLOAD_RES_ID), RT_RCDATA);
    if (!res) {
        fail_msg(L"Installer payload missing (build via windows/release.ps1).", silent);
        ExitProcess(1);
    }
    HGLOBAL loaded = LoadResource(NULL, res);
    DWORD resSize = SizeofResource(NULL, res);
    const void *resData = loaded ? LockResource(loaded) : NULL;
    if (!resData || resSize == 0) {
        fail_msg(L"Could not load embedded installer payload.", silent);
        ExitProcess(1);
    }

    TrLzmaHeader hdr;
    if (!TrLzmaParseHeader((const uint8_t *)resData, resSize, &hdr)) {
        fail_msg(L"Corrupted installer payload.", silent);
        ExitProcess(1);
    }
    SIZE_T tarSize = (SIZE_T)hdr.uncompressedSize;
    uint8_t *tarBuf = (uint8_t *)VirtualAlloc(NULL, tarSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *workspace = VirtualAlloc(NULL, hdr.probsBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!tarBuf || !workspace) {
        if (tarBuf) VirtualFree(tarBuf, 0, MEM_RELEASE);
        if (workspace) VirtualFree(workspace, 0, MEM_RELEASE);
        fail_msg(L"Out of memory while extracting installer.", silent);
        ExitProcess(1);
    }
    int dOk = TrLzmaBcjDecode((const uint8_t *)resData, resSize, tarBuf, tarSize, workspace, hdr.probsBytes);
    VirtualFree(workspace, 0, MEM_RELEASE);
    if (!dOk) {
        VirtualFree(tarBuf, 0, MEM_RELEASE);
        fail_msg(L"Failed to decompress installer payload.", silent);
        ExitProcess(1);
    }
    SIZE_T actualSize = tarSize;

    static wchar_t tmpBase[MAX_PATH];
    DWORD tmpLen = GetTempPathW(MAX_PATH, tmpBase);
    if (tmpLen == 0 || tmpLen >= MAX_PATH - 64) {
        VirtualFree(tarBuf, 0, MEM_RELEASE);
        fail_msg(L"Could not locate temporary directory.", silent);
        ExitProcess(1);
    }

    static wchar_t stageDir[512];
    if (!create_protected_stage_dir(tmpBase, stageDir, 512)) {
        VirtualFree(tarBuf, 0, MEM_RELEASE);
        fail_msg(L"Could not create protected temporary staging directory.", silent);
        ExitProcess(1);
    }

    int ok = TrTarExtractStrict(tarBuf, actualSize, stageDir, NULL);
    VirtualFree(tarBuf, 0, MEM_RELEASE);
    if (!ok) {
        remove_tree(stageDir);
        fail_msg(L"Failed to extract installer files.", silent);
        ExitProcess(1);
    }

    static wchar_t payloadDir[640];
    payloadDir[0] = 0;
    wcat_checked(payloadDir, 640, stageDir);
    wcat_checked(payloadDir, 640, L"\\TailRemote");

    static wchar_t exePath[700];
    exePath[0] = 0;
    wcat_checked(exePath, 700, payloadDir);
    wcat_checked(exePath, 700, L"\\TailRemote.exe");

    DWORD exeAttr = GetFileAttributesW(exePath);
    if (exeAttr == INVALID_FILE_ATTRIBUTES) {
        payloadDir[0] = 0;
        wcat_checked(payloadDir, 640, stageDir);
        exePath[0] = 0;
        wcat_checked(exePath, 700, payloadDir);
        wcat_checked(exePath, 700, L"\\TailRemote.exe");
        exeAttr = GetFileAttributesW(exePath);
    }

    DWORD payloadDirAttr = GetFileAttributesW(payloadDir);
    if (payloadDirAttr == INVALID_FILE_ATTRIBUTES ||
        (payloadDirAttr & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (payloadDirAttr & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        exeAttr == INVALID_FILE_ATTRIBUTES ||
        (exeAttr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        remove_tree(stageDir);
        fail_msg(L"Extracted installer files are invalid.", silent);
        ExitProcess(1);
    }

    size_t extraLen = extraArgs ? wlen(extraArgs) : 0;
    /* Worst-case quoting doubles every char plus overhead */
    size_t cmdCap = wlen(exePath) * 2 + wlen(selfSetupExe) * 2 + wlen(payloadDir) * 2 + extraLen + 128;
    HANDLE heap = GetProcessHeap();
    wchar_t *childCmd = (wchar_t *)HeapAlloc(heap, HEAP_ZERO_MEMORY, cmdCap * sizeof(wchar_t));
    if (!childCmd) {
        remove_tree(stageDir);
        fail_msg(L"Out of memory launching installer.", silent);
        ExitProcess(1);
    }

    int cmdOk = wcat_quoted(childCmd, cmdCap, exePath) &&
                wcat_checked(childCmd, cmdCap, L" --setup --from-bootstrap --setup-exe ") &&
                wcat_quoted(childCmd, cmdCap, selfSetupExe) &&
                wcat_checked(childCmd, cmdCap, L" --payload-dir ") &&
                wcat_quoted(childCmd, cmdCap, payloadDir);
    if (cmdOk && extraLen > 0) {
        cmdOk = wcat_checked(childCmd, cmdCap, L" ") && wcat_checked(childCmd, cmdCap, extraArgs);
    }

    DWORD exitCode = 1;
    if (!cmdOk) {
        fail_msg(L"Installer command line is too long.", silent);
    } else {
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        if (CreateProcessW(exePath, childCmd, NULL, NULL, FALSE, 0, NULL, payloadDir, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, INFINITE);
            GetExitCodeProcess(pi.hProcess, &exitCode);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            fail_msg(L"Could not launch TailRemote installer.", silent);
        }
    }

    HeapFree(heap, 0, childCmd);
    remove_tree(stageDir);
    ExitProcess(exitCode);
}
