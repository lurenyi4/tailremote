#include "InstallerInternal.h"
#include "Firewall.h"
#include "I18n.h"
#include "ProtectedFs.h"
#include "SettingsStore.h"
#include "SetupError.h"
#include "SmallContainers.h"
#include "WinFs.h"
#include "updater/Updater.h"
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <tlhelp32.h>
#include <wrl/client.h>
#include <algorithm>
#include <cstdint>
#include <vector>

namespace installer {
using Microsoft::WRL::ComPtr;
std::wstring gVersion = L"1.0.0";
std::wstring gSetupExe;
std::wstring gPayloadDir;
DWORD gSetupUiPid = 0;

bool isElevated() {
    return tv::fs::isCurrentProcessElevated();
}

bool isServiceInstalled() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    SC_HANDLE svc = OpenServiceW(scm, L"TailRemote", SERVICE_QUERY_STATUS);
    bool exists = svc != nullptr;
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return exists;
}

namespace fs = tv::fs;

std::wstring selfPath() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return n ? std::wstring(buf, buf + n) : std::wstring();
}

static bool isStrictLocalDrivePath(const std::wstring &p) {
    if (p.size() < 3) return false;
    // Reject UNC paths (\\server\share), device paths (\\.\, \\?\), relative paths, and drive-relative paths.
    if (!fs::isDriveLetter(p[0]) || p[1] != L':' || !fs::isSep(p[2])) return false;
    for (size_t i = 0; i < p.size(); ++i) {
        const wchar_t c = p[i];
        if (c < 0x20 || c == 0x7F || c == L'*' || c == L'?' || c == L'"' ||
            c == L'<' || c == L'>' || c == L'|') {
            return false;
        }
        if (c == L':' && i != 1) return false;
    }
    return true;
}

static std::wstring readHklmInstallLocation() {
    wchar_t buf[MAX_PATH]{};
    DWORD sz = sizeof(buf);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\TailRemote", L"InstallLocation",
                     RRF_RT_REG_SZ, nullptr, buf, &sz) == ERROR_SUCCESS &&
        wcslen(buf) > 0) {
        return buf;
    }
    return {};
}

std::wstring defaultInstallDir() {
    // Only trust HKLM InstallLocation (never HKCU) to prevent unprivileged registry hijack.
    if (std::wstring hklmDir = readHklmInstallLocation(); !hklmDir.empty()) {
        std::wstring norm = fs::stripTrailingSeparators(fs::normalize(hklmDir));
        if (isStrictLocalDrivePath(norm) && !fs::isRootPath(norm) && !fs::isPathOrAncestorReparsePoint(norm)) {
            return norm;
        }
    }
    PWSTR pf = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_ProgramFiles, 0, nullptr, &pf)) && pf) {
        auto p = fs::join(pf, L"TailRemote");
        CoTaskMemFree(pf);
        return p;
    }
    return L"C:\\Program Files\\TailRemote";
}

static std::wstring normalizeDirPath(const std::wstring &p) {
    std::wstring s = fs::weaklyCanonical(p);
    while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) s.pop_back();
    return s;
}

static bool isRegisteredInstallDir(const std::wstring &candidate) {
    std::wstring candNorm = normalizeDirPath(candidate);
    if (candNorm.empty()) return false;
    std::wstring hklmDir = readHklmInstallLocation();
    if (hklmDir.empty()) return false;
    return _wcsicmp(candNorm.c_str(), normalizeDirPath(hklmDir).c_str()) == 0;
}

static bool areExistingAncestorsTrusted(const std::wstring &normDir) {
    constexpr ACCESS_MASK kAncestorWriteMask =
        GENERIC_ALL | GENERIC_WRITE | DELETE | WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD;
    const std::wstring root = fs::rootPath(normDir);
    std::wstring cur = normDir;
    bool checkedAny = false;
    for (;;) {
        const std::wstring parent = fs::parentPath(cur);
        if (parent.empty() || _wcsicmp(parent.c_str(), cur.c_str()) == 0) break;
        if (fs::exists(parent)) {
            if (!fs::isTrustedSecurityObject(parent, true, kAncestorWriteMask, true)) {
                return false;
            }
            checkedAny = true;
        }
        if (_wcsicmp(parent.c_str(), root.c_str()) == 0) break;
        cur = parent;
    }
    return checkedAny;
}

bool isSafeInstallDir(const std::wstring &dir, std::wstring &errOut) {
    if (!isStrictLocalDrivePath(dir)) {
        errOut = L"Please choose a valid local install folder.";
        return false;
    }
    auto norm = fs::stripTrailingSeparators(fs::normalize(dir));
    if (!isStrictLocalDrivePath(norm) || fs::isRootPath(norm)) {
        errOut = L"Choose a folder inside a local drive.";
        return false;
    }
    const std::wstring root = fs::rootPath(norm);
    if (GetDriveTypeW(root.c_str()) != DRIVE_FIXED) {
        errOut = L"Choose a folder on a local fixed drive.";
        return false;
    }
    if (fs::isPathOrAncestorReparsePoint(norm)) {
        errOut = L"Install folder cannot use symbolic links or junctions.";
        return false;
    }
    if (!areExistingAncestorsTrusted(norm)) {
        errOut = L"Choose a protected system folder such as Program Files.";
        return false;
    }
    if (!fs::exists(norm)) return true;
    if (!fs::isDirectory(norm) || fs::isReparsePoint(norm)) {
        errOut = L"Selected path is not a valid folder.";
        return false;
    }
    if (fs::isEmptyDir(norm)) return true;
    if (isRegisteredInstallDir(norm)) return true;
    errOut = L"Selected folder is not empty. Choose an empty folder or the existing TailRemote folder.";
    return false;
}

static bool runHidden(const std::wstring &exe, const std::wstring &cmdLine, DWORD timeoutMs = 45000,
                      DWORD *exitOut = nullptr, DWORD *launchErrOut = nullptr, bool *timedOutOut = nullptr) {
    if (launchErrOut) *launchErrOut = 0;
    if (timedOutOut) *timedOutOut = false;
    std::wstring cmd = cmdLine;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.empty() ? nullptr : exe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        if (launchErrOut) *launchErrOut = GetLastError();
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, timeoutMs);
    DWORD code = 1;
    if (wait == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &code);
    } else if (wait == WAIT_TIMEOUT && timedOutOut) {
        *timedOutOut = true;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exitOut) *exitOut = code;
    return wait == WAIT_OBJECT_0;
}

static bool stopAndDeleteTailRemoteService(DWORD *winErrOut = nullptr) {
    if (winErrOut) *winErrOut = 0;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        if (winErrOut) *winErrOut = GetLastError();
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, L"TailRemote", SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) {
            tv::settings::restoreServiceUserAccess();
            return true;
        }
        if (winErrOut) *winErrOut = err;
        return false;
    }

    SERVICE_STATUS_PROCESS ssp{};
    DWORD needed = 0;
    if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &needed)) {
        const DWORD err = GetLastError();
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if (winErrOut) *winErrOut = err;
        return false;
    }
    if (ssp.dwCurrentState != SERVICE_STOPPED) {
        SERVICE_STATUS st{};
        if (ssp.dwCurrentState != SERVICE_STOP_PENDING && !ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
            const DWORD err = GetLastError();
            if (err != ERROR_SERVICE_NOT_ACTIVE) {
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                if (winErrOut) *winErrOut = err;
                return false;
            }
        }
        bool stopped = false;
        for (int i = 0; i < 50; ++i) {
            Sleep(200);
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp),
                                     &needed) &&
                ssp.dwCurrentState == SERVICE_STOPPED) {
                stopped = true;
                break;
            }
        }
        if (!stopped) {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            if (winErrOut) *winErrOut = ERROR_SERVICE_REQUEST_TIMEOUT;
            return false;
        }
    }

    tv::settings::restoreServiceUserAccess();

    bool ok = true;
    if (!DeleteService(svc)) {
        const DWORD err = GetLastError();
        if (err != ERROR_SERVICE_MARKED_FOR_DELETE) {
            ok = false;
            if (winErrOut) *winErrOut = err;
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

static void updateSystemPath(const std::wstring &dir, bool add) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment", 0,
                      KEY_READ | KEY_WRITE, &key) != ERROR_SUCCESS)
        return;
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(key, L"Path", nullptr, &type, nullptr, &size) == ERROR_SUCCESS && size > 0) {
        std::wstring cur(size / sizeof(wchar_t), L'\0');
        if (RegQueryValueExW(key, L"Path", nullptr, &type, reinterpret_cast<LPBYTE>(cur.data()), &size) ==
            ERROR_SUCCESS) {
            while (!cur.empty() && cur.back() == L'\0') cur.pop_back();
            std::vector<std::wstring> parts;
            size_t pos = 0;
            bool exists = false;
            while (pos <= cur.size()) {
                size_t semi = cur.find(L';', pos);
                std::wstring item = cur.substr(pos, semi == std::wstring::npos ? std::wstring::npos : semi - pos);
                if (!item.empty()) {
                    if (_wcsicmp(item.c_str(), dir.c_str()) == 0) {
                        exists = true;
                        if (!add) {
                            if (semi == std::wstring::npos) break;
                            pos = semi + 1;
                            continue;
                        }
                    }
                    parts.push_back(item);
                }
                if (semi == std::wstring::npos) break;
                pos = semi + 1;
            }
            if ((add && !exists) || (!add && exists)) {
                if (add) parts.push_back(dir);
                std::wstring joined;
                for (size_t i = 0; i < parts.size(); ++i) {
                    if (i) joined += L';';
                    joined += parts[i];
                }
                RegSetValueExW(key, L"Path", 0, REG_EXPAND_SZ, reinterpret_cast<const BYTE *>(joined.c_str()),
                               DWORD((joined.size() + 1) * sizeof(wchar_t)));
                SendMessageTimeoutW(HWND_BROADCAST, WM_SETTINGCHANGE, 0, reinterpret_cast<LPARAM>(L"Environment"),
                                    SMTO_ABORTIFHUNG, 1000, nullptr);
            }
        }
    }
    RegCloseKey(key);
}

static void createShortcutAt(const KNOWNFOLDERID &folderId, const std::wstring &targetExe) {
    PWSTR folder = nullptr;
    if (FAILED(SHGetKnownFolderPath(folderId, 0, nullptr, &folder)) || !folder)
        return;
    auto linkPath = fs::join(folder, L"TailRemote.lnk");
    CoTaskMemFree(folder);

    ComPtr<IShellLinkW> link;
    if (FAILED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&link))))
        return;
    link->SetPath(targetExe.c_str());
    link->SetWorkingDirectory(fs::parentPath(targetExe).c_str());
    link->SetDescription(L"TailRemote Remote Desktop");
    link->SetIconLocation(targetExe.c_str(), 0);
    ComPtr<IPersistFile> pf;
    if (SUCCEEDED(link.As(&pf))) {
        pf->Save(linkPath.c_str(), TRUE);
    }
}

static void removeShortcutAt(const KNOWNFOLDERID &folderId) {
    PWSTR folder = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(folderId, 0, nullptr, &folder)) && folder) {
        auto lnk = fs::join(folder, L"TailRemote.lnk");
        if (!fs::isPathOrAncestorReparsePoint(lnk) && !fs::isReparsePoint(lnk)) {
            fs::removePath(lnk);
        }
        CoTaskMemFree(folder);
    }
}

static void createStartMenuShortcut(const std::wstring &targetExe) {
    createShortcutAt(FOLDERID_CommonPrograms, targetExe);
}

static void createDesktopShortcut(const std::wstring &targetExe) {
    createShortcutAt(FOLDERID_PublicDesktop, targetExe);
}

static void removeShortcuts() {
    removeShortcutAt(FOLDERID_CommonPrograms);
    removeShortcutAt(FOLDERID_PublicDesktop);
    removeShortcutAt(FOLDERID_Desktop);
}

static void stopRunningInstances() {
    if (HWND h = FindWindowW(L"TailRemote.NativePanel", nullptr)) PostMessageW(h, WM_CLOSE, 0, 0);
    if (HWND h = FindWindowW(L"TailRemoteHost", nullptr)) PostMessageW(h, WM_CLOSE, 0, 0);
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, L"TailRemote", SERVICE_STOP | SERVICE_QUERY_STATUS);
        if (svc) {
            SERVICE_STATUS st{};
            ControlService(svc, SERVICE_CONTROL_STOP, &st);
            for (int i = 0; i < 30; ++i) {
                Sleep(200);
                SERVICE_STATUS_PROCESS ssp{};
                DWORD needed = 0;
                if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp),
                                         &needed) &&
                    ssp.dwCurrentState == SERVICE_STOPPED)
                    break;
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    const DWORD selfPid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == selfPid || (gSetupUiPid && pe.th32ProcessID == gSetupUiPid)) continue;
                if (_wcsicmp(pe.szExeFile, L"TailRemote.Panel.exe") == 0 ||
                    _wcsicmp(pe.szExeFile, L"TailRemote.exe") == 0) {
                    if (HANDLE proc = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID)) {
                        TerminateProcess(proc, 1);
                        WaitForSingleObject(proc, 3000);
                        CloseHandle(proc);
                    }
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    Sleep(250);
}

bool hardenInstallDirAcl(const std::wstring &targetDir, std::wstring &errOut, DWORD *winErrOut) {
    DWORD secErr = 0;
    if (!fs::applyProtectedInstallSecurity(targetDir, true, &secErr)) {
        if (winErrOut) *winErrOut = secErr;
        errOut = L"Could not set up the install folder.";
        return false;
    }
    if (winErrOut) *winErrOut = 0;
    return true;
}

static bool createProtectedInstallDirTree(const std::wstring &dirPath, DWORD *winErrOut) {
    if (winErrOut) *winErrOut = 0;
    const std::wstring norm = fs::stripTrailingSeparators(fs::normalize(dirPath));
    if (norm.empty() || fs::isPathOrAncestorReparsePoint(norm)) {
        if (winErrOut) *winErrOut = ERROR_ACCESS_DENIED;
        return false;
    }
    const std::wstring root = fs::rootPath(norm);
    size_t pos = root.size();
    while (pos <= norm.size()) {
        size_t slash = norm.find(L'\\', pos);
        std::wstring sub = (slash == std::wstring::npos) ? norm : norm.substr(0, slash);
        if (sub.size() > root.size()) {
            if (fs::exists(sub)) {
                if (!fs::isDirectory(sub) || fs::isReparsePoint(sub)) {
                    if (winErrOut) *winErrOut = ERROR_ACCESS_DENIED;
                    return false;
                }
            } else {
                if (!fs::ensureProtectedDirectory(sub, fs::kProtectedInstallDirSddl, winErrOut)) {
                    return false;
                }
            }
        }
        if (slash == std::wstring::npos) break;
        pos = slash + 1;
    }
    return fs::isDirectory(norm) && !fs::isPathOrAncestorReparsePoint(norm);
}

static bool copyFileSafeReplace(const std::wstring &src, const std::wstring &dst,
                                DWORD *copyErrOut, DWORD *aclErrOut, bool *aclFailedOut) {
    if (copyErrOut) *copyErrOut = 0;
    if (aclErrOut) *aclErrOut = 0;
    if (aclFailedOut) *aclFailedOut = false;
    if (fs::isPathOrAncestorReparsePoint(src) || fs::isPathOrAncestorReparsePoint(dst) ||
        (fs::exists(dst) && fs::isReparsePoint(dst))) {
        if (copyErrOut) *copyErrOut = ERROR_ACCESS_DENIED;
        return false;
    }

    const std::wstring dstDir = fs::parentPath(dst);
    std::wstring tmpDst;
    bool staged = false;
    for (int i = 0; i < 8; ++i) {
        tmpDst = fs::join(dstDir, L".tr-inst-" + fs::randomHexNonce(8) + L".tmp");
        if (fs::copyFileNoReparse(src, tmpDst)) {
            staged = true;
            break;
        }
    }
    if (!staged) {
        if (copyErrOut) *copyErrOut = GetLastError();
        return false;
    }

    DWORD secErr = 0;
    if (!fs::applyProtectedInstallSecurity(tmpDst, false, &secErr)) {
        DeleteFileW(tmpDst.c_str());
        if (aclFailedOut) *aclFailedOut = true;
        if (aclErrOut) *aclErrOut = secErr;
        return false;
    }

    DWORD lastMoveErr = 0;
    for (int attempt = 0; attempt < 12; ++attempt) {
        if (fs::isPathOrAncestorReparsePoint(dst) || (fs::exists(dst) && fs::isReparsePoint(dst))) {
            DeleteFileW(tmpDst.c_str());
            if (copyErrOut) *copyErrOut = ERROR_ACCESS_DENIED;
            return false;
        }
        if (MoveFileExW(tmpDst.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return true;
        }
        lastMoveErr = GetLastError();
        Sleep(250);
    }
    DeleteFileW(tmpDst.c_str());
    if (copyErrOut) *copyErrOut = lastMoveErr;
    return false;
}

static bool isSafeManifestEntry(const std::wstring &rel) {
    if (!fs::isSafeRelative(rel)) return false;
    for (wchar_t c : rel) {
        if (c < 0x20 || c == 0x7F || c == L':') return false;
    }
    return true;
}

static bool isStrictlyInsideTargetDir(const std::wstring &fullNorm, const std::wstring &targetDirNorm) {
    if (fullNorm.size() <= targetDirNorm.size() + 1) return false;
    if (_wcsnicmp(fullNorm.c_str(), targetDirNorm.c_str(), targetDirNorm.size()) != 0) return false;
    return fullNorm[targetDirNorm.size()] == L'\\';
}

static std::vector<std::wstring> readManifestLines(const std::wstring &manifestPath) {
    std::vector<std::wstring> out;
    if (manifestPath.empty() || fs::isPathOrAncestorReparsePoint(manifestPath) || fs::isReparsePoint(manifestPath)) {
        return out;
    }
    HANDLE f = CreateFileW(manifestPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f == INVALID_HANDLE_VALUE) return out;
    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(f, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0) {
        CloseHandle(f);
        return out;
    }
    LARGE_INTEGER sz{};
    std::string raw;
    if (GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 4 * 1024 * 1024) {
        raw.resize(static_cast<size_t>(sz.QuadPart));
        size_t done = 0;
        while (done < raw.size()) {
            DWORD got = 0;
            DWORD want = static_cast<DWORD>(std::min<size_t>(raw.size() - done, 1024u * 1024u));
            if (!ReadFile(f, raw.data() + done, want, &got, nullptr) || got == 0) {
                raw.resize(done);
                break;
            }
            done += got;
        }
    }
    CloseHandle(f);
    size_t pos = 0;
    while (pos < raw.size()) {
        size_t nl = raw.find('\n', pos);
        if (nl == std::string::npos) nl = raw.size();
        size_t end = nl;
        while (end > pos && (raw[end - 1] == '\r' || raw[end - 1] == '\n')) --end;
        if (end > pos) out.emplace_back(tv::i18n::toWide(std::string_view(raw.data() + pos, end - pos)));
        pos = (nl < raw.size()) ? (nl + 1) : raw.size();
    }
    return out;
}

static bool hasReparsePoint(const std::wstring &p) {
    return fs::isReparsePoint(p);
}

bool performInstall(const std::wstring &targetDirStr, bool installService, bool desktopShortcut,
                    std::wstring &errOut, uint32_t *codeOut) {
    if (codeOut) *codeOut = 0;
    auto failCode = [&](uint32_t code) {
        if (codeOut) *codeOut = code;
        return false;
    };
    auto failStage = [&](tv::SetupStage stage, uint32_t winErr = 0) {
        return failCode(tv::packSetupError(stage, winErr));
    };

    std::wstring targetDir = fs::stripTrailingSeparators(fs::normalize(targetDirStr));
    if (!isSafeInstallDir(targetDir, errOut)) {
        return failStage(tv::SetupStage::InvalidInstallDir);
    }

    // Always stage payload into an admin-only directory and verify Authenticode + pinned publisher
    // BEFORE stopping services, modifying targetDir, or executing anything elevated.
    std::wstring ownedStageDir;
    DWORD extractErr = 0;
    if (!gSetupExe.empty()) {
        if (!extractProtectedPayloadFromSetupExe(gSetupExe, ownedStageDir, errOut, &extractErr)) {
            return failStage(tv::SetupStage::ExtractPayload, extractErr);
        }
    } else {
        const std::wstring rawSource = gPayloadDir.empty() ? fs::parentPath(selfPath()) : gPayloadDir;
        if (!stageProtectedPayloadFromDir(rawSource, ownedStageDir, errOut, &extractErr)) {
            return failStage(tv::SetupStage::ExtractPayload, extractErr);
        }
    }
    auto cleanupOwned = [&] {
        if (!ownedStageDir.empty()) {
            fs::removeAll(ownedStageDir);
        }
    };

    std::wstring sourceRoot = ownedStageDir;
    if (hasReparsePoint(sourceRoot) || fs::isPathOrAncestorReparsePoint(sourceRoot)) {
        cleanupOwned();
        errOut = L"Could not unpack the installer files.";
        return failStage(tv::SetupStage::ExtractPayload);
    }
    if (fs::exists(fs::join(fs::join(sourceRoot, L"TailRemote"), L"TailRemote.exe")))
        sourceRoot = fs::join(sourceRoot, L"TailRemote");
    if (hasReparsePoint(sourceRoot) || !fs::isRegularFile(fs::join(sourceRoot, L"TailRemote.exe"))) {
        cleanupOwned();
        errOut = L"The installer files are incomplete.";
        return failStage(tv::SetupStage::ExtractPayload, ERROR_FILE_NOT_FOUND);
    }

    // Defense-in-depth re-verification of every extracted executable inside our admin-only staging directory.
    {
        const std::wstring selfExe = selfPath();
        const bool requireSig = tv::updater::requireAuthenticodeVerification() || isElevated();
        const tv::updater::SignerIdentity selfSigner =
            (!selfExe.empty() && tv::updater::isAuthenticodeSigned(selfExe))
                ? tv::updater::queryAuthenticodeSigner(selfExe)
                : tv::updater::SignerIdentity{};
        if (!tv::updater::verifyPayloadDirectory(sourceRoot, requireSig, selfSigner)) {
            cleanupOwned();
            errOut = L"The installer files failed signature verification.";
            return failStage(tv::SetupStage::ExtractPayload, static_cast<uint32_t>(TRUST_E_NOSIGNATURE));
        }
    }

    stopRunningInstances();

    DWORD dirErr = 0;
    if (!createProtectedInstallDirTree(targetDir, &dirErr) || fs::isPathOrAncestorReparsePoint(targetDir)) {
        cleanupOwned();
        errOut = L"Could not prepare the install folder.";
        return failStage(tv::SetupStage::PrepareInstallDir, dirErr ? dirErr : GetLastError());
    }

    // Apply protected DACL and Administrators ownership to the install directory BEFORE copying payload files.
    DWORD aclErr = 0;
    if (!hardenInstallDirAcl(targetDir, errOut, &aclErr) || !fs::isTrustedServiceDirectory(targetDir)) {
        cleanupOwned();
        errOut = L"Could not set up the install folder.";
        return failStage(tv::SetupStage::HardenPermissions, aclErr ? aclErr : ERROR_ACCESS_DENIED);
    }

    // Read previous install manifest (if upgrading) so retired files can be cleaned up after copy
    std::vector<std::wstring> previousRelPaths;
    auto manifestPath = fs::join(targetDir, L"install-manifest.txt");
    if (fs::isRegularFile(manifestPath) && !fs::isReparsePoint(manifestPath)) {
        previousRelPaths = readManifestLines(manifestPath);
    }

    std::vector<std::wstring> installedRelPaths;
    bool copyOk = true;
    bool hardenFailed = false;
    DWORD copyFailErr = 0;
    DWORD hardenFailErr = 0;
    DWORD enumFailErr = 0;
    const bool enumOk = fs::forEachRecursive(sourceRoot, [&](const fs::DirEntry &entry) {
        if (entry.isReparsePoint() || !isSafeManifestEntry(entry.relPath)) {
            errOut = L"Could not unpack the installer files.";
            copyOk = false;
            return false;
        }
        auto dst = fs::normalize(fs::join(targetDir, entry.relPath));
        if (!isStrictlyInsideTargetDir(dst, targetDir) || fs::isPathOrAncestorReparsePoint(dst)) {
            errOut = L"Could not set up the install folder.";
            hardenFailed = true;
            hardenFailErr = ERROR_ACCESS_DENIED;
            copyOk = false;
            return false;
        }
        if (entry.isDirectory()) {
            if (!createProtectedInstallDirTree(dst, &hardenFailErr) ||
                !fs::applyProtectedInstallSecurity(dst, true, &hardenFailErr)) {
                hardenFailed = true;
                if (hardenFailErr == 0) hardenFailErr = GetLastError();
                errOut = L"Could not set up the install folder.";
                copyOk = false;
                return false;
            }
            return true;
        }
        const auto dstParent = fs::parentPath(dst);
        if (!createProtectedInstallDirTree(dstParent, &hardenFailErr) ||
            !fs::applyProtectedInstallSecurity(dstParent, true, &hardenFailErr)) {
            hardenFailed = true;
            if (hardenFailErr == 0) hardenFailErr = GetLastError();
            errOut = L"Could not set up the install folder.";
            copyOk = false;
            return false;
        }
        DWORD lastCopyErr = 0;
        DWORD fileAclErr = 0;
        bool fileAclFailed = false;
        if (!copyFileSafeReplace(entry.path, dst, &lastCopyErr, &fileAclErr, &fileAclFailed)) {
            if (fileAclFailed) {
                hardenFailed = true;
                hardenFailErr = fileAclErr;
                errOut = L"Could not set up the install folder.";
            } else {
                copyFailErr = lastCopyErr;
                errOut = L"Could not copy all files. Close TailRemote and try again.";
            }
            copyOk = false;
            return false;
        }
        installedRelPaths.push_back(entry.relPath);
        return true;
    }, &enumFailErr);
    if (!copyOk || !enumOk) {
        cleanupOwned();
        if (hardenFailed) {
            return failStage(tv::SetupStage::HardenPermissions, hardenFailErr);
        }
        DWORD enumErr = copyFailErr ? copyFailErr : enumFailErr;
        if (errOut.empty()) errOut = L"Could not read the installer files.";
        return failStage(tv::SetupStage::CopyFiles, enumErr);
    }
    cleanupOwned();

    installedRelPaths.push_back(L"install-manifest.txt");

    // Remove retired files from previous manifest that are no longer in the new package (reparse-safe).
    if (!previousRelPaths.empty()) {
        auto lowerW = [](std::wstring s) {
            std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return wchar_t(towlower(c)); });
            return s;
        };
        std::vector<std::wstring> currentSet;
        currentSet.reserve(installedRelPaths.size());
        for (const auto &rel : installedRelPaths) {
            tv::insertUnique(currentSet, lowerW(fs::normalize(rel)));
        }
        std::vector<std::wstring> candidateDirs;
        for (const auto &oldRel : previousRelPaths) {
            if (!isSafeManifestEntry(oldRel)) continue;
            auto normRel = fs::normalize(oldRel);
            if (tv::containsValue(currentSet, lowerW(normRel))) continue;
            auto full = fs::normalize(fs::join(targetDir, normRel));
            if (!isStrictlyInsideTargetDir(full, targetDir)) continue;
            if (fs::isPathOrAncestorReparsePoint(full) || fs::isReparsePoint(full)) continue;
            fs::removePath(full);
            for (auto p = fs::parentPath(full);
                 isStrictlyInsideTargetDir(p, targetDir) && p != fs::parentPath(p);
                 p = fs::parentPath(p)) {
                tv::insertUnique(candidateDirs, p);
            }
        }
        tv::insertionSort(candidateDirs.begin(), candidateDirs.end(),
                          [](const auto &a, const auto &b) { return a.size() > b.size(); });
        for (const auto &d : candidateDirs) {
            if (isStrictlyInsideTargetDir(d, targetDir) &&
                !fs::isPathOrAncestorReparsePoint(d) && !fs::isReparsePoint(d)) {
                fs::removePath(d);
            }
        }
    }

    {
        std::string buf;
        for (const auto &rel : installedRelPaths) {
            buf += tv::i18n::toUtf8(rel);
            buf.push_back('\n');
        }
        if (fs::isPathOrAncestorReparsePoint(manifestPath) || fs::isReparsePoint(manifestPath) ||
            !fs::writeFileAtomicExclusive(manifestPath, L"install-manifest", buf.data(), buf.size())) {
            errOut = L"Could not set up the install folder.";
            return failStage(tv::SetupStage::HardenPermissions, GetLastError());
        }
        DWORD manifestAclErr = 0;
        if (!fs::applyProtectedInstallSecurity(manifestPath, false, &manifestAclErr)) {
            errOut = L"Could not set up the install folder.";
            return failStage(tv::SetupStage::HardenPermissions, manifestAclErr);
        }
    }

    auto hostExe = fs::join(targetDir, L"TailRemote.exe");
    if (!fs::isTrustedServiceDirectory(targetDir) || !fs::isTrustedServiceExecutable(hostExe)) {
        errOut = L"Could not verify install folder security.";
        return failStage(tv::SetupStage::HardenPermissions, ERROR_ACCESS_DENIED);
    }

    tv::ensureFirewallRules(hostExe);

    // Start Menu shortcut (always) + optional Desktop shortcut & system PATH (only after trust verification)
    createStartMenuShortcut(hostExe);
    if (desktopShortcut) createDesktopShortcut(hostExe);
    updateSystemPath(targetDir, true);

    // Registry metadata + Add/Remove Programs
    auto setRegSz = [](HKEY root, const wchar_t *sub, const wchar_t *name, const std::wstring &val) {
        RegSetKeyValueW(root, sub, name, REG_SZ, val.c_str(), DWORD((val.size() + 1) * sizeof(wchar_t)));
    };
    auto setRegDw = [](HKEY root, const wchar_t *sub, const wchar_t *name, DWORD val) {
        RegSetKeyValueW(root, sub, name, REG_DWORD, &val, sizeof(val));
    };
    constexpr auto kAppKey = L"Software\\TailRemote";
    constexpr auto kUninstKey = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\TailRemote";
    setRegSz(HKEY_LOCAL_MACHINE, kAppKey, L"InstallLocation", targetDir);
    setRegSz(HKEY_LOCAL_MACHINE, kAppKey, L"Version", gVersion);
    setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"DisplayName", L"TailRemote");
    setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"DisplayVersion", gVersion);
    setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"Publisher", L"TailRemote");
    setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"DisplayIcon", hostExe);
    setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"InstallLocation", targetDir);
    setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"UninstallString",
             L"\"" + hostExe + L"\" --setup --uninstall");
    setRegSz(HKEY_LOCAL_MACHINE, kUninstKey, L"QuietUninstallString",
             L"\"" + hostExe + L"\" --setup --uninstall /VERYSILENT");
    setRegDw(HKEY_LOCAL_MACHINE, kUninstKey, L"NoModify", 1);
    setRegDw(HKEY_LOCAL_MACHINE, kUninstKey, L"NoRepair", 1);

    if (installService) {
        DWORD svcCode = 1, launchErr = 0;
        bool timedOut = false;
        if (!runHidden(hostExe, L"\"" + hostExe + L"\" --install-service", 20000, &svcCode, &launchErr, &timedOut)) {
            uint32_t packed = timedOut
                ? tv::packSetupError(tv::SetupStage::ServiceStart, ERROR_TIMEOUT)
                : tv::packSetupError(tv::SetupStage::ServiceLaunch, launchErr);
            errOut = tv::formatSetupError(packed);
            return failCode(packed);
        }
        if (svcCode != 0) {
            uint32_t packed = tv::isPackedSetupError(svcCode)
                ? svcCode
                : tv::packSetupError(tv::SetupStage::ServiceLaunch, svcCode);
            errOut = tv::formatSetupError(packed);
            return failCode(packed);
        }
    } else if (isServiceInstalled()) {
        DWORD svcErr = 0;
        if (!stopAndDeleteTailRemoteService(&svcErr)) {
            uint32_t packed = tv::packSetupError(tv::SetupStage::ServiceRemove, svcErr);
            errOut = tv::formatSetupError(packed);
            return failCode(packed);
        }
    }
    return true;
}

bool performUninstall(std::wstring &errOut, uint32_t *codeOut) {
    if (codeOut) *codeOut = 0;
    // Resolve install directory from HKLM only (never HKCU).
    std::wstring targetDir = fs::stripTrailingSeparators(fs::normalize(defaultInstallDir()));

    // Stop and delete the Windows service directly via SCM API — never execute targetDir\TailRemote.exe elevated.
    stopAndDeleteTailRemoteService();
    stopRunningInstances();
    tv::removeFirewallRules();

    removeShortcuts();
    RegDeleteKeyValueW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"TailRemote");
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TailRemote");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\TailRemote");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, L"Software\\TailRemote");

    // Only touch filesystem / System PATH if targetDir is a trusted local service install directory with no reparse points.
    const bool targetDirSafe =
        isStrictLocalDrivePath(targetDir) &&
        !fs::isRootPath(targetDir) &&
        GetDriveTypeW(fs::rootPath(targetDir).c_str()) == DRIVE_FIXED &&
        !fs::isPathOrAncestorReparsePoint(targetDir) &&
        fs::isDirectory(targetDir) &&
        fs::isTrustedServiceDirectory(targetDir);

    if (targetDirSafe) {
        updateSystemPath(targetDir, false);

        auto hostExe = fs::join(targetDir, L"TailRemote.exe");
        std::vector<std::wstring> relFiles;
        auto manifestPath = fs::join(targetDir, L"install-manifest.txt");
        if (fs::isRegularFile(manifestPath) && !fs::isReparsePoint(manifestPath)) {
            relFiles = readManifestLines(manifestPath);
        } else {
            // Fallback for legacy installs predating install-manifest.txt
            relFiles = {
                L"TailRemote.exe", L"tailremote.com", L"LICENSE", L"THIRD_PARTY_LICENSES.md",
                L"Uninstall.exe", L"install-manifest.txt",
            };
            auto webDir = fs::join(targetDir, L"Web");
            if (fs::isDirectory(webDir) && !fs::isReparsePoint(webDir)) {
                fs::forEachRecursive(webDir, [&](const fs::DirEntry &entry) {
                    if (entry.isReparsePoint()) return false;
                    if (entry.isRegularFile()) {
                        relFiles.push_back(fs::join(L"Web", entry.relPath));
                    }
                    return true;
                });
            }
        }

        std::vector<std::wstring> candidateDirs;
        auto selfNorm = fs::normalize(selfPath());
        for (const auto &rel : relFiles) {
            if (!isSafeManifestEntry(rel)) continue;
            auto full = fs::normalize(fs::join(targetDir, rel));
            if (!isStrictlyInsideTargetDir(full, targetDir)) continue;
            if (_wcsicmp(full.c_str(), selfNorm.c_str()) == 0) continue;
            if (fs::isPathOrAncestorReparsePoint(full) || fs::isReparsePoint(full)) continue;
            fs::removePath(full);
            for (auto p = fs::parentPath(full);
                 isStrictlyInsideTargetDir(p, targetDir) && p != fs::parentPath(p);
                 p = fs::parentPath(p)) {
                tv::insertUnique(candidateDirs, p);
            }
        }
        if (!fs::isPathOrAncestorReparsePoint(manifestPath) && !fs::isReparsePoint(manifestPath)) {
            fs::removePath(manifestPath);
        }

        // Remove empty subdirectories bottom-up (deepest first; removePath refuses non-empty dirs)
        tv::insertionSort(candidateDirs.begin(), candidateDirs.end(),
                          [](const auto &a, const auto &b) { return a.size() > b.size(); });
        for (const auto &d : candidateDirs) {
            if (isStrictlyInsideTargetDir(d, targetDir) &&
                !fs::isPathOrAncestorReparsePoint(d) && !fs::isReparsePoint(d)) {
                fs::removePath(d);
            }
        }

        // Elevated deferred cleanup: wait for the setup UI (or self) to exit, then delete
        // TailRemote.exe / legacy Uninstall.exe and remove targetDir only if empty.
        auto legacyUninstall = fs::join(targetDir, L"Uninstall.exe");
        const bool hostSafe = !fs::isPathOrAncestorReparsePoint(hostExe) && !fs::isReparsePoint(hostExe);
        const bool legacySafe = !fs::isPathOrAncestorReparsePoint(legacyUninstall) && !fs::isReparsePoint(legacyUninstall);
        if (hostSafe) MoveFileExW(hostExe.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        if (legacySafe) MoveFileExW(legacyUninstall.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);

        DWORD waitPid = gSetupUiPid ? gSetupUiPid : GetCurrentProcessId();
        wchar_t sysDir[MAX_PATH]{};
        const UINT sysLen = GetSystemDirectoryW(sysDir, ARRAYSIZE(sysDir));
        if (sysLen > 0 && sysLen < ARRAYSIZE(sysDir)) {
            auto psExe = fs::join(fs::join(fs::join(std::wstring_view(sysDir, sysLen), L"WindowsPowerShell"), L"v1.0"),
                                  L"powershell.exe");
            wchar_t *parentEnv = GetEnvironmentStringsW();
            auto cleanup = buildDeferredUninstallCleanup(
                psExe, waitPid, hostSafe ? hostExe : L"", legacySafe ? legacyUninstall : L"", targetDir, parentEnv);
            if (parentEnv) FreeEnvironmentStringsW(parentEnv);
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(psExe.c_str(), cleanup.commandLine.data(), nullptr, nullptr, FALSE,
                               DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
                               cleanup.environmentBlock.data(), nullptr, &si, &pi)) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
    }
    (void)errOut;
    return true;
}

} // namespace installer
