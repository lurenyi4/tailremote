#include "Updater.h"
#include "UpdaterInternal.h"
#include "Firewall.h"
#include "HttpClient.h"
#include "I18n.h"
#include "ProtectedFs.h"
#include "WinFs.h"
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <softpub.h>
#include <wintrust.h>
#include <shellapi.h>
#include <objbase.h>
#include <servprov.h>
#include <shlguid.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shldisp.h>
#include <exdisp.h>
#include <oleauto.h>
#include <tlhelp32.h>
#include <userenv.h>
#include <wtsapi32.h>
#include <wrl/client.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <cwchar>
#include <cwctype>

namespace tv::updater {
namespace {

using Microsoft::WRL::ComPtr;

bool httpDownloadToFile(const std::wstring& url, const std::wstring& dest, std::string& error,
                        const std::function<void(uint64_t, uint64_t)>& onProgress = nullptr) {
    return tv::http::downloadFile(url, dest, error, L"TailRemote-Updater/1.0",
                                  512ULL * 1024ULL * 1024ULL, 10000, 15000, onProgress,
                                  [](const std::wstring& candidate) { return isApprovedUpdateUrlW(candidate); });
}

std::wstring trimWide(std::wstring_view s) {
    size_t start = 0;
    while (start < s.size() && (s[start] == L' ' || s[start] == L'\t' || s[start] == L'\r' || s[start] == L'\n')) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && (s[end - 1] == L' ' || s[end - 1] == L'\t' || s[end - 1] == L'\r' || s[end - 1] == L'\n')) {
        --end;
    }
    return std::wstring(s.substr(start, end - start));
}

bool wideEqualsIgnoreCase(const std::wstring& a, const std::wstring& b) {
    return !a.empty() && !b.empty() && _wcsicmp(a.c_str(), b.c_str()) == 0;
}

std::wstring certNameString(PCCERT_CONTEXT cert, DWORD type, void* typePara) {
    if (!cert) return {};
    const DWORD len = CertGetNameStringW(cert, type, 0, typePara, nullptr, 0);
    if (len <= 1) return {};
    std::wstring out(len, L'\0');
    const DWORD written = CertGetNameStringW(cert, type, 0, typePara, out.data(), len);
    if (written <= 1) return {};
    out.resize(written - 1);
    return trimWide(out);
}

std::wstring quoteWin32Arg(const std::wstring& arg) {
    std::wstring out = L"\"";
    for (size_t i = 0; i < arg.size(); ++i) {
        size_t bs = 0;
        while (i < arg.size() && arg[i] == L'\\') {
            ++bs;
            ++i;
        }
        if (i == arg.size()) {
            out.append(bs * 2, L'\\');
            break;
        } else if (arg[i] == L'"') {
            out.append(bs * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(bs, L'\\');
            out.push_back(arg[i]);
        }
    }
    out.push_back(L'"');
    return out;
}

bool isTokenElevated(HANDLE token) {
    if (!token) return false;
    TOKEN_ELEVATION elev{};
    DWORD sz = sizeof(elev);
    return GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &sz) && elev.TokenIsElevated != 0;
}

bool isRunningAsSystem() {
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID sysSid = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &sysSid)) {
        return false;
    }
    BOOL isMember = FALSE;
    CheckTokenMembership(nullptr, sysSid, &isMember);
    FreeSid(sysSid);
    if (isMember != FALSE) return true;
    DWORD sessionId = 0;
    return ProcessIdToSessionId(GetCurrentProcessId(), &sessionId) && sessionId == 0;
}

bool launchInActiveConsoleSession(const std::wstring& exePath,
                                  const std::wstring& args,
                                  const std::wstring& workDir) {
    const DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId == 0xFFFFFFFF || sessionId == 0) return false;
    HANDLE rawUserToken = nullptr;
    if (!WTSQueryUserToken(sessionId, &rawUserToken) || !rawUserToken) return false;

    HANDLE launchToken = rawUserToken;
    HANDLE linkedToken = nullptr;
    if (isTokenElevated(rawUserToken)) {
        TOKEN_LINKED_TOKEN lt{};
        DWORD ltSz = sizeof(lt);
        if (GetTokenInformation(rawUserToken, TokenLinkedToken, &lt, sizeof(lt), &ltSz) &&
            lt.LinkedToken && !isTokenElevated(lt.LinkedToken)) {
            linkedToken = lt.LinkedToken;
            launchToken = linkedToken;
        } else {
            if (lt.LinkedToken) CloseHandle(lt.LinkedToken);
            CloseHandle(rawUserToken);
            return false;
        }
    }

    LPVOID envBlock = nullptr;
    const BOOL hasEnv = CreateEnvironmentBlock(&envBlock, launchToken, FALSE);

    std::wstring cmd = quoteWin32Arg(exePath);
    if (!args.empty()) {
        cmd += L" ";
        cmd += args;
    }
    wchar_t desktop[] = L"winsta0\\default";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.lpDesktop = desktop;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;
    PROCESS_INFORMATION pi{};
    const DWORD flags = hasEnv ? CREATE_UNICODE_ENVIRONMENT : 0;
    const BOOL ok = CreateProcessAsUserW(
        launchToken, exePath.c_str(), cmd.data(), nullptr, nullptr, FALSE,
        flags, hasEnv ? envBlock : nullptr,
        workDir.empty() ? nullptr : workDir.c_str(), &si, &pi);
    if (ok) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (hasEnv && envBlock) DestroyEnvironmentBlock(envBlock);
    if (linkedToken) CloseHandle(linkedToken);
    CloseHandle(rawUserToken);
    return ok != FALSE;
}

bool launchViaExplorerToken(const std::wstring& exePath,
                            const std::wstring& args,
                            const std::wstring& workDir) {
    HWND shellWnd = GetShellWindow();
    if (!shellWnd) return false;
    DWORD shellPid = 0;
    GetWindowThreadProcessId(shellWnd, &shellPid);
    if (shellPid == 0) return false;

    fs::enableProcessPrivilege(SE_INCREASE_QUOTA_NAME);
    fs::enableProcessPrivilege(SE_IMPERSONATE_NAME);

    HANDLE shellProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellPid);
    if (!shellProc) return false;

    HANDLE shellToken = nullptr;
    const BOOL gotTok = OpenProcessToken(shellProc, TOKEN_DUPLICATE | TOKEN_QUERY, &shellToken);
    CloseHandle(shellProc);
    if (!gotTok || !shellToken) return false;

    // Never launch using an Explorer token that is itself elevated.
    if (isTokenElevated(shellToken)) {
        CloseHandle(shellToken);
        return false;
    }

    HANDLE primaryToken = nullptr;
    constexpr DWORD kDupAccess =
        TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID;
    const BOOL dupOk = DuplicateTokenEx(
        shellToken, kDupAccess, nullptr, SecurityImpersonation, TokenPrimary, &primaryToken);
    CloseHandle(shellToken);
    if (!dupOk || !primaryToken) return false;

    LPVOID envBlock = nullptr;
    const BOOL hasEnv = CreateEnvironmentBlock(&envBlock, primaryToken, FALSE);

    std::wstring cmd = quoteWin32Arg(exePath);
    if (!args.empty()) {
        cmd += L" ";
        cmd += args;
    }
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;
    PROCESS_INFORMATION pi{};
    const DWORD flags = hasEnv ? CREATE_UNICODE_ENVIRONMENT : 0;
    const BOOL ok = CreateProcessWithTokenW(
        primaryToken, LOGON_WITH_PROFILE, exePath.c_str(), cmd.data(), flags,
        hasEnv ? envBlock : nullptr,
        workDir.empty() ? nullptr : workDir.c_str(), &si, &pi);
    if (ok) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (hasEnv && envBlock) DestroyEnvironmentBlock(envBlock);
    CloseHandle(primaryToken);
    return ok != FALSE;
}

bool shellExecuteViaExplorer(const std::wstring& target,
                             const std::wstring& args,
                             const std::wstring& workDir,
                             const std::wstring& verb = L"open",
                             int showCmd = SW_SHOWNORMAL) {
    // Only invoke Explorer automation when Explorer itself is non-elevated.
    if (HWND shellWnd = GetShellWindow()) {
        DWORD shellPid = 0;
        GetWindowThreadProcessId(shellWnd, &shellPid);
        if (shellPid != 0) {
            if (HANDLE shellProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellPid)) {
                HANDLE shellToken = nullptr;
                bool shellElevated = false;
                if (OpenProcessToken(shellProc, TOKEN_QUERY, &shellToken) && shellToken) {
                    shellElevated = isTokenElevated(shellToken);
                    CloseHandle(shellToken);
                }
                CloseHandle(shellProc);
                if (shellElevated) return false;
            }
        }
    } else {
        return false;
    }

    const HRESULT initHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    const bool shouldUninit = (initHr == S_OK || initHr == S_FALSE);
    if (FAILED(initHr) && initHr != RPC_E_CHANGED_MODE) return false;
    struct ComUninitGuard {
        bool active;
        ~ComUninitGuard() { if (active) CoUninitialize(); }
    } comGuard{shouldUninit};

    ComPtr<IShellWindows> psw;
    if (FAILED(CoCreateInstance(CLSID_ShellWindows, nullptr, CLSCTX_LOCAL_SERVER, IID_PPV_ARGS(&psw))) || !psw) {
        return false;
    }
    VARIANT vEmpty{};
    VariantInit(&vEmpty);
    long hwnd = 0;
    ComPtr<IDispatch> disp;
    if (FAILED(psw->FindWindowSW(&vEmpty, &vEmpty, SWC_DESKTOP, &hwnd, SWFO_NEEDDISPATCH, &disp)) || !disp) {
        return false;
    }
    ComPtr<IServiceProvider> sp;
    if (FAILED(disp.As(&sp)) || !sp) return false;
    ComPtr<IShellBrowser> sb;
    if (FAILED(sp->QueryService(SID_STopLevelBrowser, IID_PPV_ARGS(&sb))) || !sb) return false;
    ComPtr<IShellView> sv;
    if (FAILED(sb->QueryActiveShellView(&sv)) || !sv) return false;
    ComPtr<IDispatch> bgDisp;
    if (FAILED(sv->GetItemObject(SVGIO_BACKGROUND, IID_PPV_ARGS(&bgDisp))) || !bgDisp) return false;
    ComPtr<IShellFolderViewDual> sfvd;
    if (FAILED(bgDisp.As(&sfvd)) || !sfvd) return false;
    ComPtr<IDispatch> appDisp;
    if (FAILED(sfvd->get_Application(&appDisp)) || !appDisp) return false;
    ComPtr<IShellDispatch2> sd;
    if (FAILED(appDisp.As(&sd)) || !sd) return false;

    struct BstrGuard {
        BSTR b = nullptr;
        explicit BstrGuard(const std::wstring& s) : b(s.empty() ? nullptr : SysAllocString(s.c_str())) {}
        ~BstrGuard() { if (b) SysFreeString(b); }
    };
    BstrGuard bTarget(target);
    BstrGuard bArgs(args);
    BstrGuard bDir(workDir);
    BstrGuard bVerb(verb);
    if (!bTarget.b) return false;

    VARIANT vArgs{}, vDir{}, vVerb{}, vShow{};
    VariantInit(&vArgs);
    VariantInit(&vDir);
    VariantInit(&vVerb);
    VariantInit(&vShow);
    if (bArgs.b) { vArgs.vt = VT_BSTR; vArgs.bstrVal = bArgs.b; }
    if (bDir.b) { vDir.vt = VT_BSTR; vDir.bstrVal = bDir.b; }
    if (bVerb.b) { vVerb.vt = VT_BSTR; vVerb.bstrVal = bVerb.b; }
    vShow.vt = VT_I4;
    vShow.lVal = showCmd;

#pragma push_macro("ShellExecute")
#undef ShellExecute
    const HRESULT hr = sd->ShellExecute(bTarget.b, vArgs, vDir, vVerb, vShow);
#pragma pop_macro("ShellExecute")
    return SUCCEEDED(hr);
}

uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

bool readExactAt(HANDLE f, uint64_t offset, void* dst, size_t len) {
    LARGE_INTEGER li{};
    li.QuadPart = static_cast<LONGLONG>(offset);
    if (!SetFilePointerEx(f, li, nullptr, FILE_BEGIN)) return false;
    auto* out = static_cast<uint8_t*>(dst);
    size_t done = 0;
    while (done < len) {
        DWORD want = static_cast<DWORD>(std::min<size_t>(len - done, 1024u * 1024u));
        DWORD got = 0;
        if (!ReadFile(f, out + done, want, &got, nullptr) || got == 0) return false;
        done += got;
    }
    return true;
}

bool isReservedDosNameAscii(std::string_view seg) {
    size_t baseLen = seg.find('.');
    if (baseLen == std::string_view::npos) baseLen = seg.size();
    while (baseLen > 0 && seg[baseLen - 1] == ' ') --baseLen;
    if (baseLen < 3 || baseLen > 4) return false;
    char up[4]{};
    for (size_t i = 0; i < baseLen; ++i) {
        unsigned char c = static_cast<unsigned char>(seg[i]);
        up[i] = static_cast<char>(std::toupper(c));
    }
    if (baseLen == 3) {
        return (up[0] == 'C' && up[1] == 'O' && up[2] == 'N') ||
               (up[0] == 'P' && up[1] == 'R' && up[2] == 'N') ||
               (up[0] == 'A' && up[1] == 'U' && up[2] == 'X') ||
               (up[0] == 'N' && up[1] == 'U' && up[2] == 'L');
    }
    if (baseLen == 4 && up[3] >= '0' && up[3] <= '9') {
        return (up[0] == 'C' && up[1] == 'O' && up[2] == 'M') ||
               (up[0] == 'L' && up[1] == 'P' && up[2] == 'T');
    }
    return false;
}

bool sanitizeZipEntryName(std::string_view raw, bool& isDirOut, std::string& normLowerOut) {
    normLowerOut.clear();
    if (raw.empty() || raw.size() > 1024) return false;
    if (raw.front() == '/' || raw.front() == '\\') return false;
    isDirOut = (raw.back() == '/' || raw.back() == '\\');
    for (unsigned char c : raw) {
        if (c < 0x20 || c == 0x7f || c == ':' || c == '<' || c == '>' ||
            c == '"' || c == '|' || c == '?' || c == '*') {
            return false;
        }
    }
    size_t pos = 0;
    while (pos < raw.size()) {
        while (pos < raw.size() && (raw[pos] == '/' || raw[pos] == '\\')) ++pos;
        if (pos >= raw.size()) break;
        size_t start = pos;
        while (pos < raw.size() && raw[pos] != '/' && raw[pos] != '\\') ++pos;
        std::string_view seg = raw.substr(start, pos - start);
        if (seg == "." || seg == "..") return false;
        if (seg.back() == '.' || seg.back() == ' ') return false;
        if (isReservedDosNameAscii(seg)) return false;
        if (!normLowerOut.empty()) normLowerOut.push_back('/');
        for (unsigned char c : seg) {
            normLowerOut.push_back(static_cast<char>(std::tolower(c)));
        }
    }
    return !normLowerOut.empty();
}

bool validatePortableZipArchive(const std::wstring& zipPath, std::string& error) {
    if (zipPath.empty() || fs::isPathOrAncestorReparsePoint(zipPath) || !fs::isRegularFile(zipPath)) {
        error = "Update archive path is invalid";
        return false;
    }
    HANDLE f = CreateFileW(zipPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        error = "Could not open update archive";
        return false;
    }
    struct HandleGuard {
        HANDLE h = INVALID_HANDLE_VALUE;
        ~HandleGuard() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    } fGuard{f};

    BY_HANDLE_FILE_INFORMATION fi{};
    LARGE_INTEGER szLi{};
    if (!GetFileInformationByHandle(f, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 ||
        !GetFileSizeEx(f, &szLi)) {
        error = "Update archive is invalid";
        return false;
    }
    constexpr uint64_t kMaxArchiveBytes = 512ULL * 1024ULL * 1024ULL;
    if (szLi.QuadPart < 22 || static_cast<uint64_t>(szLi.QuadPart) > kMaxArchiveBytes) {
        error = "Update archive size is invalid";
        return false;
    }
    const uint64_t fileSize = static_cast<uint64_t>(szLi.QuadPart);
    const size_t tailLen = static_cast<size_t>(std::min<uint64_t>(fileSize, 65557ULL));
    const uint64_t tailStart = fileSize - tailLen;
    std::vector<uint8_t> tail(tailLen);
    if (!readExactAt(f, tailStart, tail.data(), tailLen)) {
        error = "Could not read update archive";
        return false;
    }

    size_t eocdIdx = std::string::npos;
    for (size_t i = tailLen - 22; ; --i) {
        if (readLe32(tail.data() + i) == 0x06054b50u) {
            const uint16_t commentLen = readLe16(tail.data() + i + 20);
            if (i + 22u + commentLen == tailLen) {
                eocdIdx = i;
                break;
            }
        }
        if (i == 0) break;
    }
    if (eocdIdx == std::string::npos) {
        error = "Update archive is corrupted";
        return false;
    }

    const uint8_t* eocd = tail.data() + eocdIdx;
    const uint16_t diskNum = readLe16(eocd + 4);
    const uint16_t cdDisk = readLe16(eocd + 6);
    const uint16_t diskEntries = readLe16(eocd + 8);
    const uint16_t totalEntries = readLe16(eocd + 10);
    const uint32_t cdSize = readLe32(eocd + 12);
    const uint32_t cdOffset = readLe32(eocd + 16);
    const uint64_t eocdOffset = tailStart + eocdIdx;

    if (diskNum != 0 || cdDisk != 0 || diskEntries != totalEntries ||
        totalEntries == 0 || totalEntries > 4096 ||
        cdSize == 0xFFFFFFFFu || cdOffset == 0xFFFFFFFFu ||
        cdSize > 16u * 1024u * 1024u ||
        static_cast<uint64_t>(cdOffset) > eocdOffset ||
        static_cast<uint64_t>(cdSize) > eocdOffset - static_cast<uint64_t>(cdOffset)) {
        error = "Update archive directory is invalid";
        return false;
    }

    std::vector<uint8_t> cd(cdSize);
    if (!readExactAt(f, cdOffset, cd.data(), cdSize)) {
        error = "Could not read update archive directory";
        return false;
    }

    std::vector<std::string> fileEntries;
    fileEntries.reserve(totalEntries);
    uint64_t totalUncompressed = 0;
    bool hasHostExe = false;
    size_t pos = 0;
    for (uint16_t idx = 0; idx < totalEntries; ++idx) {
        if (pos + 46u > cd.size() || readLe32(cd.data() + pos) != 0x02014b50u) {
            error = "Update archive contains malformed entry";
            return false;
        }
        const uint8_t* ent = cd.data() + pos;
        const uint16_t flags = readLe16(ent + 8);
        const uint32_t compSize = readLe32(ent + 20);
        const uint32_t uncompSize = readLe32(ent + 24);
        const uint16_t nameLen = readLe16(ent + 28);
        const uint16_t extraLen = readLe16(ent + 30);
        const uint16_t commentLen = readLe16(ent + 32);
        const uint32_t extAttr = readLe32(ent + 38);
        const uint32_t localOff = readLe32(ent + 42);
        pos += 46u;
        if (static_cast<size_t>(nameLen) + extraLen + commentLen > cd.size() - pos) {
            error = "Update archive entry out of bounds";
            return false;
        }

        if ((flags & 0x0001u) != 0 ||
            compSize == 0xFFFFFFFFu || uncompSize == 0xFFFFFFFFu || localOff == 0xFFFFFFFFu ||
            uncompSize > 256u * 1024u * 1024u ||
            static_cast<uint64_t>(uncompSize) > kMaxArchiveBytes - totalUncompressed) {
            error = "Update archive contains unsupported entry";
            return false;
        }
        totalUncompressed += uncompSize;

        // Reject Unix symlinks/special files and Windows reparse points.
        const uint32_t unixType = (extAttr >> 16) & 0xF000u;
        if (unixType != 0 && unixType != 0x8000u && unixType != 0x4000u) {
            error = "Update archive contains unsupported link entry";
            return false;
        }
        if ((extAttr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            error = "Update archive contains unsupported reparse point";
            return false;
        }

        const std::string_view rawName(reinterpret_cast<const char*>(cd.data() + pos), nameLen);
        pos += static_cast<size_t>(nameLen) + extraLen + commentLen;

        bool isDir = false;
        std::string normLower;
        if (!sanitizeZipEntryName(rawName, isDir, normLower)) {
            error = "Update archive contains unsafe path";
            return false;
        }
        if (isDir && uncompSize != 0) {
            error = "Update archive directory entry has data";
            return false;
        }

        // Verify matching Local File Header to prevent central-directory vs local-header spoofing.
        if (static_cast<uint64_t>(localOff) + 30u > cdOffset) {
            error = "Update archive local header out of bounds";
            return false;
        }
        uint8_t lfh[30]{};
        if (!readExactAt(f, localOff, lfh, sizeof(lfh)) || readLe32(lfh) != 0x04034b50u) {
            error = "Update archive local header is invalid";
            return false;
        }
        const uint16_t lfhNameLen = readLe16(lfh + 26);
        if (lfhNameLen != nameLen || static_cast<uint64_t>(localOff) + 30u + lfhNameLen > cdOffset) {
            error = "Update archive header mismatch";
            return false;
        }
        std::string lfhName(lfhNameLen, '\0');
        if (!readExactAt(f, static_cast<uint64_t>(localOff) + 30u, lfhName.data(), lfhNameLen) ||
            lfhName != rawName) {
            error = "Update archive entry name mismatch";
            return false;
        }

        if (!isDir) {
            fileEntries.push_back(normLower);
            if (normLower == "tailremote.exe") {
                hasHostExe = true;
            } else {
                const size_t slash = normLower.find('/');
                if (slash != std::string::npos && normLower.substr(slash + 1) == "tailremote.exe" &&
                    normLower.find('/', slash + 1) == std::string::npos) {
                    hasHostExe = true;
                }
            }
        }
    }

    if (pos != cd.size() || !hasHostExe) {
        error = "Update archive structure is invalid";
        return false;
    }
    std::sort(fileEntries.begin(), fileEntries.end());
    if (std::adjacent_find(fileEntries.begin(), fileEntries.end()) != fileEntries.end()) {
        error = "Update archive contains duplicate entries";
        return false;
    }
    return true;
}

std::wstring createUpdateStagingDir() {
    return fs::createProtectedStagingDir(L"TailRemoteUpdate", fs::isCurrentProcessElevated());
}

bool extractZipWithTar(const std::wstring& zipPath, const std::wstring& destDir, std::string& error) {
    if (!validatePortableZipArchive(zipPath, error)) {
        return false;
    }
    if (fs::isPathOrAncestorReparsePoint(destDir)) {
        error = "Invalid update staging directory";
        return false;
    }
    fs::removeAll(destDir);
    if (!fs::createDirectories(destDir) || fs::isPathOrAncestorReparsePoint(destDir)) {
        error = "Could not prepare update staging directory";
        return false;
    }

    wchar_t sysDir[MAX_PATH]{};
    const UINT sysLen = GetSystemDirectoryW(sysDir, ARRAYSIZE(sysDir));
    if (sysLen == 0 || sysLen >= ARRAYSIZE(sysDir)) {
        error = "Could not locate system directory";
        return false;
    }
    auto tarExe = fs::join(std::wstring_view(sysDir, sysLen), L"tar.exe");
    std::wstring cmd = L"\"" + tarExe + L"\" -xf \"" + zipPath + L"\" -C \"" + destDir + L"\"";

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(tarExe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        error = "Could not launch tar.exe to extract update";
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, 60000);
    DWORD exitCode = 1;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wait != WAIT_OBJECT_0 || exitCode != 0) {
        error = "Failed to extract update archive";
        return false;
    }
    return true;
}

std::wstring locateExtractedRoot(const std::wstring& stageDir) {
    if (fs::exists(fs::join(stageDir, L"TailRemote.exe"))) return stageDir;
    auto nested = fs::join(stageDir, L"TailRemote");
    if (fs::exists(fs::join(nested, L"TailRemote.exe"))) return nested;
    std::wstring found;
    fs::forEachDirEntry(stageDir, [&](const fs::DirEntry& entry) {
        if (entry.isDirectory() && !entry.isReparsePoint() && fs::exists(fs::join(entry.path, L"TailRemote.exe"))) {
            found = entry.path;
            return false;
        }
        return true;
    });
    return found;
}

void waitForPid(DWORD pid, DWORD timeoutMs) {
    if (pid == 0 || pid == GetCurrentProcessId()) return;
    HANDLE h = OpenProcess(SYNCHRONIZE, FALSE, pid);
    if (!h) return;
    WaitForSingleObject(h, timeoutMs);
    CloseHandle(h);
}

void waitForTargetDirProcesses(const std::wstring& targetDir, DWORD timeoutMs) {
    const DWORD selfPid = GetCurrentProcessId();
    const ULONGLONG start = GetTickCount64();
    while (GetTickCount64() - start < timeoutMs) {
        bool anyRunning = false;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    if (pe.th32ProcessID == selfPid) continue;
                    if (_wcsicmp(pe.szExeFile, L"TailRemote.exe") != 0 &&
                        _wcsicmp(pe.szExeFile, L"TailRemote.Panel.exe") != 0)
                        continue;
                    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                    if (!proc) continue;
                    wchar_t pathBuf[MAX_PATH]{};
                    DWORD sz = ARRAYSIZE(pathBuf);
                    if (QueryFullProcessImageNameW(proc, 0, pathBuf, &sz)) {
                        if (detail::pathsEquivalent(fs::parentPath(std::wstring_view(pathBuf, sz)), targetDir))
                            anyRunning = true;
                    }
                    CloseHandle(proc);
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
        if (!anyRunning) return;
        Sleep(200);
    }
}

bool stopTailRemoteServiceIfRunning() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"TailRemote", SERVICE_STOP | SERVICE_QUERY_STATUS);
    bool wasRunning = false;
    if (svc) {
        SERVICE_STATUS_PROCESS ssp{};
        DWORD needed = 0;
        if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) &&
            ssp.dwCurrentState != SERVICE_STOPPED) {
            wasRunning = true;
            SERVICE_STATUS st{};
            ControlService(svc, SERVICE_CONTROL_STOP, &st);
            for (int i = 0; i < 40; ++i) {
                Sleep(250);
                if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed) &&
                    ssp.dwCurrentState == SERVICE_STOPPED)
                    break;
            }
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return wasRunning;
}

void startTailRemoteService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, L"TailRemote", SERVICE_START);
    if (svc) {
        StartServiceW(svc, 0, nullptr);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

bool copyFileSafeReplace(const std::wstring& src, const std::wstring& dst, bool hardenForService) {
    if (fs::isPathOrAncestorReparsePoint(src) || fs::isPathOrAncestorReparsePoint(dst)) {
        return false;
    }
    if (fs::exists(dst) && fs::isReparsePoint(dst)) {
        return false;
    }
    const std::wstring dstDir = fs::parentPath(dst);
    std::wstring tmpPath;
    bool staged = false;
    for (int i = 0; i < 8; ++i) {
        tmpPath = fs::join(dstDir, L".tr-upd-" + fs::randomHexNonce(8) + L".tmp");
        if (fs::copyFileNoReparse(src, tmpPath)) {
            staged = true;
            break;
        }
    }
    if (!staged) return false;

    if (hardenForService && !fs::applyProtectedInstallSecurity(tmpPath, false)) {
        DeleteFileW(tmpPath.c_str());
        return false;
    }

    for (int attempt = 0; attempt < 15; ++attempt) {
        if (fs::exists(dst) && fs::isReparsePoint(dst)) {
            DeleteFileW(tmpPath.c_str());
            return false;
        }
        if (MoveFileExW(tmpPath.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return true;
        }
        Sleep(300);
    }
    DeleteFileW(tmpPath.c_str());
    return false;
}

bool copyDirectoryWithRetry(const std::wstring& src, const std::wstring& dst, bool hardenForService) {
    if (fs::isPathOrAncestorReparsePoint(src) || fs::hasReparsePointInTree(src) ||
        fs::isPathOrAncestorReparsePoint(dst)) {
        return false;
    }
    bool allOk = true;
    const bool enumOk = fs::forEachRecursive(src, [&](const fs::DirEntry& entry) {
        if (entry.isReparsePoint()) {
            allOk = false;
            return false;
        }
        auto target = fs::join(dst, entry.relPath);
        if (fs::isPathOrAncestorReparsePoint(target) || (fs::exists(target) && fs::isReparsePoint(target))) {
            allOk = false;
            return false;
        }
        if (entry.isDirectory()) {
            if (!fs::createDirectories(target) || fs::isReparsePoint(target)) {
                allOk = false;
                return false;
            }
            if (hardenForService && !fs::applyProtectedInstallSecurity(target, true)) {
                allOk = false;
                return false;
            }
            return true;
        }
        const auto targetParent = fs::parentPath(target);
        if (!fs::createDirectories(targetParent) || fs::isPathOrAncestorReparsePoint(targetParent)) {
            allOk = false;
            return false;
        }
        if (hardenForService && !fs::applyProtectedInstallSecurity(targetParent, true)) {
            allOk = false;
            return false;
        }
        if (!copyFileSafeReplace(entry.path, target, hardenForService)) {
            allOk = false;
            return false;
        }
        return true;
    });
    return enumOk && allOk;
}

bool waitForInstallerProcess(HANDLE proc, std::string& error) {
    if (!proc) {
        error = "Installer process handle unavailable";
        return false;
    }
    DWORD wait = WaitForSingleObject(proc, 180000);
    DWORD exitCode = 1;
    BOOL gotCode = GetExitCodeProcess(proc, &exitCode);
    CloseHandle(proc);
    if (wait == WAIT_TIMEOUT) {
        error = "Update installer timed out";
        return false;
    }
    if (wait != WAIT_OBJECT_0 || !gotCode || exitCode != 0) {
        error = "Update installer failed or was cancelled (exit code " + std::to_string(exitCode) + ")";
        return false;
    }
    return true;
}

} // namespace

bool requireAuthenticodeVerification() {
#if defined(TAILREMOTE_RELEASE_BUILD)
    return true;
#elif defined(TAILREMOTE_ALLOW_UNSIGNED_DEV)
    return isAuthenticodeSigned(detail::selfExecutablePath());
#else
    return true;
#endif
}

bool verifyPayloadDirectory(const std::wstring& rootDir,
                            bool requireSignature,
                            const SignerIdentity& installedSelf) {
    if (rootDir.empty() || fs::isPathOrAncestorReparsePoint(rootDir) || fs::hasReparsePointInTree(rootDir)) {
        return false;
    }
    const auto hostExe = fs::join(rootDir, L"TailRemote.exe");
    if (!fs::isRegularFile(hostExe) || fs::isReparsePoint(hostExe)) return false;

    bool allValid = true;
    const bool enumOk = fs::forEachRecursive(rootDir, [&](const fs::DirEntry& entry) {
        if (entry.isReparsePoint()) {
            allValid = false;
            return false;
        }
        if (requireSignature && entry.isRegularFile() && isExecutablePayloadPath(entry.path)) {
            if (!verifyTrustedUpdateBinary(entry.path, installedSelf)) {
                allValid = false;
                return false;
            }
        }
        return true;
    });
    return enumOk && allValid;
}

bool launchProcessUnelevated(const std::wstring& exePath,
                             const std::wstring& args,
                             const std::wstring& workDir) {
    if (exePath.empty() || fs::isPathOrAncestorReparsePoint(exePath) || !fs::isRegularFile(exePath)) {
        return false;
    }
    if (!fs::isCurrentProcessElevated()) {
        std::wstring cmd = quoteWin32Arg(exePath);
        if (!args.empty()) {
            cmd += L" ";
            cmd += args;
        }
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_SHOWNORMAL;
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(exePath.c_str(), cmd.data(), nullptr, nullptr, FALSE, 0, nullptr,
                            workDir.empty() ? nullptr : workDir.c_str(), &si, &pi)) {
            return false;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return true;
    }
    if (isRunningAsSystem()) {
        return launchInActiveConsoleSession(exePath, args, workDir);
    }
    if (launchViaExplorerToken(exePath, args, workDir)) {
        return true;
    }
    return shellExecuteViaExplorer(exePath, args, workDir, L"open", SW_SHOWNORMAL);
}

bool openUrlUnelevated(const std::wstring& url, void* ownerHwnd) {
    if (url.size() <= 8) return false;
    auto hasPrefixI = [](std::wstring_view s, std::wstring_view prefix) {
        if (s.size() < prefix.size()) return false;
        for (size_t i = 0; i < prefix.size(); ++i) {
            if (std::towlower(s[i]) != std::towlower(prefix[i])) return false;
        }
        return true;
    };
    if (!hasPrefixI(url, L"https://") && !hasPrefixI(url, L"http://")) {
        return false;
    }
    if (!fs::isCurrentProcessElevated()) {
        const HINSTANCE rc = ShellExecuteW(static_cast<HWND>(ownerHwnd), L"open", url.c_str(),
                                           nullptr, nullptr, SW_SHOWNORMAL);
        return reinterpret_cast<INT_PTR>(rc) > 32;
    }
    if (isRunningAsSystem()) {
        return false;
    }
    return shellExecuteViaExplorer(url, L"", L"", L"open", SW_SHOWNORMAL);
}

std::string computeFileSha256(const std::wstring& filePath) {
    if (filePath.empty() || fs::isPathOrAncestorReparsePoint(filePath)) return {};
    HANDLE f = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (f == INVALID_HANDLE_VALUE) return {};

    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(f, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        CloseHandle(f);
        return {};
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) != 0) {
        CloseHandle(f);
        return {};
    }

    DWORD hashObjSize = 0, cbData = 0, hashLen = 0;
    bool ok = (BCryptGetProperty(hAlg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&hashObjSize), sizeof(hashObjSize), &cbData, 0) == 0) &&
              (BCryptGetProperty(hAlg, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&hashLen), sizeof(hashLen), &cbData, 0) == 0);
    std::vector<uint8_t> hashObj(hashObjSize);
    std::vector<uint8_t> digest(hashLen);

    if (ok && BCryptCreateHash(hAlg, &hHash, hashObj.data(), hashObjSize, nullptr, 0, 0) == 0) {
        char buf[65536];
        for (;;) {
            DWORD got = 0;
            if (!ReadFile(f, buf, sizeof(buf), &got, nullptr)) {
                ok = false;
                break;
            }
            if (got == 0) break;
            if (BCryptHashData(hHash, reinterpret_cast<PUCHAR>(buf), got, 0) != 0) {
                ok = false;
                break;
            }
        }
        if (ok) ok = (BCryptFinishHash(hHash, digest.data(), hashLen, 0) == 0);
    } else {
        ok = false;
    }
    CloseHandle(f);

    if (hHash) BCryptDestroyHash(hHash);
    if (hAlg) BCryptCloseAlgorithmProvider(hAlg, 0);
    if (!ok || digest.size() != 32) return {};

    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (uint8_t b : digest) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0x0f]);
    }
    return out;
}

long verifyAuthenticodeSignature(const std::wstring& filePath) {
    if (filePath.empty() || fs::isPathOrAncestorReparsePoint(filePath) || fs::isReparsePoint(filePath)) {
        return TRUST_E_NOSIGNATURE;
    }
    HANDLE hFile = CreateFileW(filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                               FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        return TRUST_E_NOSIGNATURE;
    }
    struct HandleGuard {
        HANDLE h = INVALID_HANDLE_VALUE;
        ~HandleGuard() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    } fileGuard{hFile};

    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(hFile, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        return TRUST_E_NOSIGNATURE;
    }

    auto verifyWithFlags = [&](DWORD extraProvFlags) -> LONG {
        WINTRUST_FILE_INFO fileInfo{};
        fileInfo.cbStruct = sizeof(fileInfo);
        fileInfo.pcwszFilePath = filePath.c_str();
        fileInfo.hFile = hFile;

        WINTRUST_DATA wt{};
        wt.cbStruct = sizeof(wt);
        wt.dwUIChoice = WTD_UI_NONE;
        wt.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
        wt.dwUnionChoice = WTD_CHOICE_FILE;
        wt.pFile = &fileInfo;
        wt.dwStateAction = WTD_STATEACTION_VERIFY;
        wt.dwProvFlags = WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | WTD_DISABLE_MD2_MD4 | extraProvFlags;

        GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wt);

        wt.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &wt);
        return status;
    };

    // Prefer cached CRL/OCSP first; retry online if chaining or revocation data needs network retrieval.
    LONG status = verifyWithFlags(WTD_CACHE_ONLY_URL_RETRIEVAL);
    if (status == CERT_E_UNTRUSTEDROOT || status == CERT_E_CHAINING ||
        status == CRYPT_E_REVOCATION_OFFLINE || status == CERT_E_REVOCATION_FAILURE ||
        status == CRYPT_E_NO_REVOCATION_CHECK) {
        status = verifyWithFlags(0);
    }
    return status;
}

bool isAuthenticodeSigned(const std::wstring& filePath) {
    return verifyAuthenticodeSignature(filePath) == ERROR_SUCCESS;
}

SignerIdentity queryAuthenticodeSigner(const std::wstring& filePath) {
    SignerIdentity id;
    if (filePath.empty() || fs::isPathOrAncestorReparsePoint(filePath) || fs::isReparsePoint(filePath)) return id;

    HCERTSTORE hStore = nullptr;
    HCRYPTMSG hMsg = nullptr;
    if (!CryptQueryObject(CERT_QUERY_OBJECT_FILE, filePath.c_str(),
                          CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                          CERT_QUERY_FORMAT_FLAG_BINARY, 0, nullptr, nullptr, nullptr,
                          &hStore, &hMsg, nullptr)) {
        return id;
    }

    DWORD signerInfoSize = 0;
    if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, nullptr, &signerInfoSize) &&
        signerInfoSize > 0 && signerInfoSize <= 1024 * 1024) {
        std::vector<uint8_t> buf(signerInfoSize);
        if (CryptMsgGetParam(hMsg, CMSG_SIGNER_INFO_PARAM, 0, buf.data(), &signerInfoSize)) {
            const auto* signerInfo = reinterpret_cast<const CMSG_SIGNER_INFO*>(buf.data());
            CERT_INFO certInfo{};
            certInfo.Issuer = signerInfo->Issuer;
            certInfo.SerialNumber = signerInfo->SerialNumber;
            PCCERT_CONTEXT cert = CertFindCertificateInStore(
                hStore, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SUBJECT_CERT, &certInfo, nullptr);
            if (cert) {
                id.organization = certNameString(cert, CERT_NAME_ATTR_TYPE, const_cast<char*>(szOID_ORGANIZATION_NAME));
                id.commonName = certNameString(cert, CERT_NAME_ATTR_TYPE, const_cast<char*>(szOID_COMMON_NAME));
                id.displayName = certNameString(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, nullptr);
                CertFreeCertificateContext(cert);
            }
        }
    }

    if (hStore) CertCloseStore(hStore, 0);
    if (hMsg) CryptMsgClose(hMsg);
    return id;
}

bool isTrustedUpdatePublisher(const SignerIdentity& candidate, const SignerIdentity& installedSelf) {
    const std::wstring candOrg = trimWide(candidate.organization);
    const std::wstring candCn = trimWide(candidate.commonName);
    const std::wstring candDisplay = trimWide(candidate.displayName);
    if (candOrg.empty() && candCn.empty() && candDisplay.empty()) return false;

    const std::wstring kRedDawn = L"Red Dawn Digital LLC";
    const std::wstring kSignPathOrg = L"SignPath Foundation";

    // Official EV/OV publisher: Red Dawn Digital LLC (require O match and matching/empty CN).
    if (wideEqualsIgnoreCase(candOrg, kRedDawn) &&
        (candCn.empty() || wideEqualsIgnoreCase(candCn, kRedDawn))) {
        return true;
    }

    // Official SignPath Foundation certificate must specifically identify TailRemote / Lewis Orton;
    // never accept O=SignPath Foundation alone (SignPath signs many unrelated open-source projects).
    if (wideEqualsIgnoreCase(candOrg, kSignPathOrg)) {
        static constexpr const wchar_t* kAllowedSignPathCns[] = {
            L"TailRemote",
            L"Lewis Orton",
            L"Open Source Developer, Lewis Orton",
        };
        for (const wchar_t* cn : kAllowedSignPathCns) {
            if (wideEqualsIgnoreCase(candCn, std::wstring(cn))) {
                return true;
            }
        }
        return false;
    }
    if (wideEqualsIgnoreCase(candCn, kSignPathOrg) || wideEqualsIgnoreCase(candDisplay, kSignPathOrg)) {
        return false;
    }

    // Custom / self-signed / enterprise builds: require exact match on both O and CN when present.
    const std::wstring selfOrg = trimWide(installedSelf.organization);
    const std::wstring selfCn = trimWide(installedSelf.commonName);
    const std::wstring selfDisplay = trimWide(installedSelf.displayName);
    if (wideEqualsIgnoreCase(selfOrg, kSignPathOrg) || wideEqualsIgnoreCase(selfCn, kSignPathOrg)) {
        return false;
    }
    if (!selfOrg.empty() && !selfCn.empty()) {
        return wideEqualsIgnoreCase(candOrg, selfOrg) && wideEqualsIgnoreCase(candCn, selfCn);
    }
    if (!selfOrg.empty()) {
        return wideEqualsIgnoreCase(candOrg, selfOrg) && candCn.empty();
    }
    if (!selfCn.empty()) {
        return candOrg.empty() && wideEqualsIgnoreCase(candCn, selfCn);
    }
    if (!selfDisplay.empty() && !wideEqualsIgnoreCase(selfDisplay, kSignPathOrg)) {
        return candOrg.empty() && candCn.empty() && wideEqualsIgnoreCase(candDisplay, selfDisplay);
    }
    return false;
}

bool isExecutablePayloadPath(const std::wstring& filePath) {
    const std::wstring ext = fs::extension(filePath);
    return _wcsicmp(ext.c_str(), L".exe") == 0 ||
           _wcsicmp(ext.c_str(), L".com") == 0 ||
           _wcsicmp(ext.c_str(), L".dll") == 0;
}

bool verifyTrustedUpdateBinary(const std::wstring& filePath, const SignerIdentity& installedSelf) {
    if (filePath.empty() || fs::isPathOrAncestorReparsePoint(filePath) ||
        fs::isReparsePoint(filePath) || !fs::isRegularFile(filePath)) {
        return false;
    }
    if (verifyAuthenticodeSignature(filePath) != ERROR_SUCCESS) return false;
    return isTrustedUpdatePublisher(queryAuthenticodeSigner(filePath), installedSelf);
}

ApplyResult downloadAndApplyUpdate(const UpdateInfo& info,
                                   bool relaunchPanel,
                                   unsigned long panelPid,
                                   const std::function<void(ApplyStage)>& onStage,
                                   const std::function<void(double)>& onProgress) {
    ApplyResult res;
    if (!isValidUpdateVersion(info.version) || info.urls.empty() || !detail::isValidSha256Hex(info.sha256)) {
        res.error = "Invalid update metadata";
        return res;
    }
    const std::string curVer = currentVersion();
    if (!isNewerVersion(info.version, curVer)) {
        res.error = "Update version is not newer than installed version";
        return res;
    }

    std::vector<std::string> approvedUrls;
    approvedUrls.reserve(info.urls.size());
    for (const auto& u : info.urls) {
        if (isApprovedUpdateUrl(u)) approvedUrls.push_back(u);
    }
    if (approvedUrls.empty()) {
        res.error = "No approved update download URLs";
        return res;
    }

    const auto updateDir = createUpdateStagingDir();
    if (updateDir.empty()) {
        res.error = "Could not prepare update folder";
        return res;
    }
    // Never interpolate info.version into filesystem paths; use fixed constant staging filenames.
    const std::wstring filename = info.isSetup ? L"update-setup.exe" : L"update-portable.zip";
    const auto downloadPath = fs::join(updateDir, filename);

    if (onStage) onStage(ApplyStage::Downloading);
    bool downloaded = false;
    std::string lastErr;
    for (const auto& u : approvedUrls) {
        std::string err;
        ULONGLONG lastEmit = 0;
        auto progCb = [&](uint64_t got, uint64_t total) {
            if (!onProgress) return;
            const ULONGLONG now = GetTickCount64();
            if (now - lastEmit < 120 && (total == 0 || got < total)) return;
            lastEmit = now;
            double p = total > 0 ? std::clamp(static_cast<double>(got) / static_cast<double>(total), 0.0, 1.0) : 0.0;
            onProgress(p);
        };
        if (httpDownloadToFile(i18n::toWide(u), downloadPath, err, progCb)) {
            if (onProgress) onProgress(1.0);
            downloaded = true;
            break;
        }
        lastErr = err;
    }
    if (!downloaded) {
        fs::removeAll(updateDir);
        res.error = lastErr.empty() ? "All download mirrors failed" : lastErr;
        return res;
    }

    if (onStage) onStage(ApplyStage::Verifying);
    if (fs::isPathOrAncestorReparsePoint(downloadPath) || fs::isReparsePoint(downloadPath) ||
        !fs::isRegularFile(downloadPath)) {
        fs::removeAll(updateDir);
        res.error = "Downloaded update file is invalid";
        return res;
    }
    const std::string actualSha = computeFileSha256(downloadPath);
    if (actualSha.empty() || detail::toLowerAscii(actualSha) != detail::toLowerAscii(info.sha256)) {
        fs::removeAll(updateDir);
        res.error = "SHA-256 verification failed";
        return res;
    }

    const std::wstring selfPath = detail::selfExecutablePath();
    const bool requireSignature = requireAuthenticodeVerification();
    const SignerIdentity installedSelf = isAuthenticodeSigned(selfPath) ? queryAuthenticodeSigner(selfPath) : SignerIdentity{};
    if (info.isSetup) {
        if (requireSignature && !verifyTrustedUpdateBinary(downloadPath, installedSelf)) {
            fs::removeAll(updateDir);
            res.error = "Authenticode signature verification failed";
            return res;
        }
        const std::string downloadedVer = queryFileVersion(downloadPath);
        if (downloadedVer.empty() || !isNewerVersion(downloadedVer, curVer)) {
            fs::removeAll(updateDir);
            res.error = "Update binary version rollback check failed";
            return res;
        }
        if (onStage) onStage(ApplyStage::Installing);
        const std::wstring setupParams = relaunchPanel ? L"/VERYSILENT --open-panel" : L"/VERYSILENT";
        std::wstring setupCmd = L"\"" + downloadPath + L"\" " + setupParams;
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        HANDLE childProc = nullptr;
        if (CreateProcessW(downloadPath.c_str(), setupCmd.data(), nullptr, nullptr, FALSE,
                           DETACHED_PROCESS | CREATE_NO_WINDOW, nullptr, updateDir.c_str(), &si, &pi)) {
            CloseHandle(pi.hThread);
            childProc = pi.hProcess;
        } else {
            SHELLEXECUTEINFOW sei{sizeof sei};
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = L"open";
            sei.lpFile = downloadPath.c_str();
            sei.lpParameters = setupParams.c_str();
            sei.lpDirectory = updateDir.c_str();
            sei.nShow = SW_SHOWNORMAL;
            if (!ShellExecuteExW(&sei)) {
                fs::removeAll(updateDir);
                res.error = GetLastError() == ERROR_CANCELLED ? "Update cancelled." : "Failed to launch installer";
                return res;
            }
            childProc = sei.hProcess;
        }
        const bool ok = waitForInstallerProcess(childProc, res.error);
        fs::removeAll(updateDir);
        if (!ok) return res;
        res.ok = true;
        return res;
    }

    // Portable zip update flow
    const auto stageDir = fs::join(updateDir, L"stage-" + fs::randomHexNonce(8));
    std::string extractErr;
    if (!extractZipWithTar(downloadPath, stageDir, extractErr)) {
        fs::removeAll(updateDir);
        res.error = extractErr;
        return res;
    }
    if (fs::hasReparsePointInTree(stageDir)) {
        fs::removeAll(updateDir);
        res.error = "Extracted update archive contains unsupported links";
        return res;
    }
    const auto sourceRoot = locateExtractedRoot(stageDir);
    if (sourceRoot.empty()) {
        fs::removeAll(updateDir);
        res.error = "Extracted archive does not contain TailRemote.exe";
        return res;
    }
    if (!verifyPayloadDirectory(sourceRoot, requireSignature, installedSelf)) {
        fs::removeAll(updateDir);
        res.error = "Authenticode signature verification failed";
        return res;
    }
    const std::string extractedVer = queryFileVersion(fs::join(sourceRoot, L"TailRemote.exe"));
    if (extractedVer.empty() || !isNewerVersion(extractedVer, curVer)) {
        fs::removeAll(updateDir);
        res.error = "Update binary version rollback check failed";
        return res;
    }

    if (onStage) onStage(ApplyStage::Installing);
    const auto targetDir = detail::selfExecutableDir();
    const auto hostExe = fs::join(targetDir, L"TailRemote.exe");
    const auto helperExe = fs::join(updateDir, L"TailRemote-updater.exe");
    if (!fs::copyFileNoReparse(hostExe, helperExe)) {
        fs::removeAll(updateDir);
        res.error = "Could not prepare update helper";
        return res;
    }

    std::wstring cmd = L"\"" + helperExe + L"\" --apply-update \"" +
                       sourceRoot + L"\" \"" + targetDir + L"\" " +
                       (relaunchPanel ? L"1 " : L"0 ") + std::to_wstring(panelPid);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(helperExe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        DETACHED_PROCESS | CREATE_NO_WINDOW, nullptr, updateDir.c_str(), &si, &pi)) {
        fs::removeAll(updateDir);
        res.error = "Could not launch update helper";
        return res;
    }
    CloseHandle(pi.hThread);
    if (!waitForInstallerProcess(pi.hProcess, res.error)) {
        fs::removeAll(updateDir);
        return res;
    }
    res.ok = true;
    return res;
}

int runApplyUpdate(const std::vector<std::wstring>& args) {
    // args: ["--apply-update", sourceDir, targetDir, relaunchPanel, panelPid]
    if (args.size() < 5) return 1;
    std::wstring sourceDir = args[1];
    std::wstring targetDir = args[2];
    bool relaunchPanel = (args[3] == L"1");
    DWORD panelPid = 0;
    {
        wchar_t* end = nullptr;
        unsigned long parsed = std::wcstoul(args[4].c_str(), &end, 10);
        if (end && end != args[4].c_str()) panelPid = static_cast<DWORD>(parsed);
    }

    if (sourceDir.empty() || targetDir.empty() ||
        !fs::isAbsolute(sourceDir) || !fs::isAbsolute(targetDir) ||
        fs::isPathOrAncestorReparsePoint(sourceDir) || fs::isPathOrAncestorReparsePoint(targetDir)) {
        return 1;
    }

    const bool elevated = fs::isCurrentProcessElevated();
    std::wstring ownedAdminStage;
    std::wstring verifiedSourceDir = sourceDir;
    if (elevated && !fs::isTrustedServiceDirectory(sourceDir)) {
        ownedAdminStage = fs::createProtectedStagingDir(L"TailRemoteApplyStage", true);
        if (ownedAdminStage.empty() || !copyDirectoryWithRetry(sourceDir, ownedAdminStage, true)) {
            if (!ownedAdminStage.empty()) fs::removeAll(ownedAdminStage);
            return 1;
        }
        verifiedSourceDir = ownedAdminStage;
    }
    auto cleanupAdminStage = [&] {
        if (!ownedAdminStage.empty()) fs::removeAll(ownedAdminStage);
    };

    const std::wstring selfPath = detail::selfExecutablePath();
    const bool requireSignature = requireAuthenticodeVerification();
    const SignerIdentity installedSelf = isAuthenticodeSigned(selfPath) ? queryAuthenticodeSigner(selfPath) : SignerIdentity{};
    if (!verifyPayloadDirectory(verifiedSourceDir, requireSignature, installedSelf)) {
        cleanupAdminStage();
        return 1;
    }

    const std::string sourceVer = queryFileVersion(fs::join(verifiedSourceDir, L"TailRemote.exe"));
    std::string targetVer = queryFileVersion(fs::join(targetDir, L"TailRemote.exe"));
    if (targetVer.empty()) targetVer = currentVersion();
    if (sourceVer.empty() || !isNewerVersion(sourceVer, targetVer)) {
        cleanupAdminStage();
        return 1;
    }

    // Ask running TailRemoteHost tray window to close gracefully
    if (HWND hostWnd = FindWindowW(L"TailRemoteHost", nullptr)) {
        PostMessageW(hostWnd, WM_CLOSE, 0, 0);
    }
    if (HWND panelWnd = FindWindowW(L"TailRemote.NativePanel", nullptr)) {
        PostMessageW(panelWnd, WM_CLOSE, 0, 0);
    }

    waitForPid(panelPid, 10000);
    waitForTargetDirProcesses(targetDir, 15000);

    bool serviceWasRunning = stopTailRemoteServiceIfRunning();
    const bool hardenForService = elevated && fs::isTrustedServiceDirectory(targetDir);
    bool ok = true;
    if (hardenForService) {
        ok = fs::applyProtectedInstallSecurity(targetDir, true);
    }
    if (ok) {
        ok = copyDirectoryWithRetry(verifiedSourceDir, targetDir, hardenForService);
    }
    cleanupAdminStage();
    if (ok) ensureFirewallRules(fs::join(targetDir, L"TailRemote.exe"));

    if (serviceWasRunning) {
        startTailRemoteService();
        if (relaunchPanel) {
            auto hostExe = fs::join(targetDir, L"TailRemote.exe");
            if (fs::exists(hostExe)) {
                launchProcessUnelevated(hostExe, L"--panel", targetDir);
            }
        }
    } else {
        auto hostExe = fs::join(targetDir, L"TailRemote.exe");
        if (fs::exists(hostExe)) {
            launchProcessUnelevated(hostExe, relaunchPanel ? L"" : L"--tray", targetDir);
        }
    }

    // Best-effort cleanup of staging directory
    auto parent = fs::parentPath(sourceDir);
    if (fs::filename(parent).starts_with(L"stage-"))
        fs::removeAll(parent);
    else if (fs::filename(sourceDir).starts_with(L"stage-"))
        fs::removeAll(sourceDir);

    return ok ? 0 : 1;
}

} // namespace tv::updater
