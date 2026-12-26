#include "SettingsStore.h"
#include "ProtectedFs.h"
#include "WinFs.h"
#include <windows.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <shlobj.h>
#include <wtsapi32.h>
#include <algorithm>
#include <atomic>
#include <mutex>
#include <vector>

namespace tv::settings {
namespace {

std::mutex gSettingsMutex;

bool isRunningAsSystem() {
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID sysSid = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &sysSid))
        return false;
    BOOL isMember = FALSE;
    CheckTokenMembership(nullptr, sysSid, &isMember);
    FreeSid(sysSid);
    return isMember != FALSE;
}

std::wstring knownFolderPath(REFKNOWNFOLDERID id, HANDLE token = nullptr) {
    PWSTR p = nullptr;
    HRESULT hr = SHGetKnownFolderPath(id, 0, token, &p);
    if (FAILED(hr) || !p)
        return {};
    std::wstring dir(p);
    CoTaskMemFree(p);
    return fs::join(fs::join(dir, L"TailRemote"), L"settings.json");
}

// Resolves the logged-in user's LocalAppData settings path even when running as SYSTEM
// (used for one-time migration into ProgramData).
std::wstring legacyUserSettingsPath() {
    if (!isRunningAsSystem()) {
        return knownFolderPath(FOLDERID_LocalAppData, nullptr);
    }
    HANDLE userToken = nullptr;
    DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId != 0xFFFFFFFF && WTSQueryUserToken(sessionId, &userToken)) {
        auto path = knownFolderPath(FOLDERID_LocalAppData, userToken);
        CloseHandle(userToken);
        return path;
    }
    return {};
}

bool isRunningAsAdmins() {
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    PSID adminsSid = nullptr;
    if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                  0, 0, 0, 0, 0, 0, &adminsSid))
        return false;
    BOOL isMember = FALSE;
    CheckTokenMembership(nullptr, adminsSid, &isMember);
    FreeSid(adminsSid);
    return isMember != FALSE;
}

std::vector<BYTE> tokenUserSidBytes(HANDLE token) {
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    if (size == 0) return {};
    std::vector<BYTE> buf(size);
    if (!GetTokenInformation(token, TokenUser, buf.data(), size, &size)) return {};
    const auto* user = reinterpret_cast<const TOKEN_USER*>(buf.data());
    if (!user->User.Sid || !IsValidSid(user->User.Sid)) return {};
    const DWORD sidLen = GetLengthSid(user->User.Sid);
    std::vector<BYTE> sid(sidLen);
    if (!CopySid(sidLen, sid.data(), user->User.Sid)) return {};
    return sid;
}

std::wstring sidToString(PSID sid) {
    if (!sid || !IsValidSid(sid)) return {};
    LPWSTR sidStr = nullptr;
    if (!ConvertSidToStringSidW(sid, &sidStr) || !sidStr) return {};
    std::wstring out(sidStr);
    LocalFree(sidStr);
    return out;
}

constexpr wchar_t kServiceUserKey[] = L"SOFTWARE\\TailRemote\\ServiceUser";

std::vector<BYTE> savedServiceUserSid() {
    DWORD size = SECURITY_MAX_SID_SIZE;
    std::vector<BYTE> sid(size);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kServiceUserKey, L"Sid", RRF_RT_REG_BINARY,
                     nullptr, sid.data(), &size) != ERROR_SUCCESS || size < 8 ||
        !IsValidSid(sid.data()) || GetLengthSid(sid.data()) != size) return {};
    sid.resize(size);
    return sid;
}

std::vector<BYTE> settingsAclUserSid(const std::wstring& path) {
    if (path.empty() || fs::isPathOrAncestorReparsePoint(path)) return {};
    HANDLE file = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (file == INVALID_HANDLE_VALUE) return {};
    BY_HANDLE_FILE_INFORMATION info{};
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    const bool valid = GetFileInformationByHandle(file, &info) &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        fs::handleMatchesExpectedPath(file, path) &&
        GetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                        nullptr, nullptr, &dacl, nullptr, &sd) == ERROR_SUCCESS;
    CloseHandle(file);
    struct SdGuard { PSECURITY_DESCRIPTOR p; ~SdGuard() { if (p) LocalFree(p); } } guard{sd};
    if (!valid || !dacl) return {};
    constexpr DWORD readExec = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* entry = nullptr;
        if (!GetAce(dacl, i, &entry)) return {};
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(entry);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || (ace->Header.AceFlags & INHERIT_ONLY_ACE) ||
            (ace->Mask & readExec) != readExec) continue;
        PSID sid = const_cast<DWORD*>(&ace->SidStart);
        if (!IsValidSid(sid) || IsWellKnownSid(sid, WinLocalSystemSid) ||
            IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) continue;
        DWORD nameSize = 0, domainSize = 0;
        SID_NAME_USE type{};
        LookupAccountSidW(nullptr, sid, nullptr, &nameSize, nullptr, &domainSize, &type);
        std::vector<wchar_t> name(nameSize), domain(domainSize);
        if (!LookupAccountSidW(nullptr, sid, name.data(), &nameSize, domain.data(), &domainSize, &type) ||
            type != SidTypeUser) continue;
        std::vector<BYTE> result(GetLengthSid(sid));
        if (CopySid(static_cast<DWORD>(result.size()), result.data(), sid)) return result;
    }
    return {};
}

std::vector<BYTE> interactiveUserSid() {
    DWORD processId = 0;
    GetWindowThreadProcessId(GetShellWindow(), &processId);
    HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
    if (!process) return {};
    HANDLE token = nullptr;
    const bool opened = OpenProcessToken(process, TOKEN_QUERY, &token) != FALSE;
    CloseHandle(process);
    if (!opened) return {};
    auto sid = tokenUserSidBytes(token);
    CloseHandle(token);
    return sid;
}

std::vector<BYTE> authorizedUserSidBytes() {
    if (!isRunningAsSystem()) {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return {};
        auto sid = tokenUserSidBytes(token);
        CloseHandle(token);
        return sid;
    }
    HANDLE userToken = nullptr;
    DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId != 0xFFFFFFFF && WTSQueryUserToken(sessionId, &userToken)) {
        auto sid = tokenUserSidBytes(userToken);
        CloseHandle(userToken);
        return sid;
    }
    return savedServiceUserSid();
}

bool isSafePrivateUserSidString(std::wstring_view sid) {
    if (fs::isValidUserAccountSid(sid)) return true;
    // Also accept Microsoft Entra ID / Azure AD user SIDs (S-1-12-1-...).
    if (!sid.starts_with(L"S-1-12-1-") || sid.size() <= 9) return false;
    for (size_t i = 9; i < sid.size(); ++i) {
        const wchar_t c = sid[i];
        if (!((c >= L'0' && c <= L'9') || c == L'-')) return false;
    }
    return sid.back() != L'-';
}

std::wstring buildPrivateSddlBytes(bool isDirectory,
                                   const std::vector<BYTE>& userSidBytes,
                                   bool serviceMode) {
    const std::wstring userSid = userSidBytes.empty() ? L"" : sidToString(const_cast<BYTE*>(userSidBytes.data()));
    return buildPrivateSddl(isDirectory, userSid, serviceMode);
}

bool isPathReparsePoint(const std::wstring& path) {
    return fs::isPathOrAncestorReparsePoint(path);
}

bool isAdminOrSystemSid(PSID sid) {
    if (!sid || !IsValidSid(sid)) return false;
    return IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid);
}

bool isTrustedSid(PSID sid, const std::vector<BYTE>& authorizedUserSid) {
    if (isAdminOrSystemSid(sid)) {
        return true;
    }
    if (sid && IsValidSid(sid) && !authorizedUserSid.empty() &&
        EqualSid(sid, const_cast<BYTE*>(authorizedUserSid.data()))) {
        return true;
    }
    return false;
}

bool verifyHandleSecurity(HANDLE handle, const std::vector<BYTE>& authorizedUserSid,
                          bool checkRead = false, bool requireAdminOnlyWrite = false) {
    PSID ownerSid = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &ownerSid, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS || !sd) {
        return false;
    }
    struct SdGuard { PSECURITY_DESCRIPTOR p; ~SdGuard() { if (p) LocalFree(p); } } guard{sd};

    if (requireAdminOnlyWrite ? !isAdminOrSystemSid(ownerSid) : !isTrustedSid(ownerSid, authorizedUserSid)) {
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    if (!GetSecurityDescriptorControl(sd, &control, &revision) || (control & SE_DACL_PROTECTED) == 0) {
        return false;
    }
    if (!dacl) {
        return false;
    }
    ACL_SIZE_INFORMATION aclInfo{};
    if (!GetAclInformation(dacl, &aclInfo, sizeof(aclInfo), AclSizeInformation)) {
        return false;
    }
    constexpr DWORD kWriteMask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
                                 FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | DELETE | GENERIC_WRITE | GENERIC_ALL;
    constexpr DWORD kReadMask = FILE_READ_DATA | FILE_LIST_DIRECTORY | FILE_READ_EA | FILE_READ_ATTRIBUTES |
                                READ_CONTROL | GENERIC_READ | GENERIC_ALL;
    for (DWORD i = 0; i < aclInfo.AceCount; ++i) {
        LPVOID acePtr = nullptr;
        if (!GetAce(dacl, i, &acePtr) || !acePtr) return false;
        const auto* hdr = static_cast<const ACE_HEADER*>(acePtr);
        if (hdr->AceType == ACCESS_ALLOWED_ACE_TYPE) {
            const auto* allow = static_cast<const ACCESS_ALLOWED_ACE*>(acePtr);
            PSID aceSid = reinterpret_cast<PSID>(const_cast<DWORD*>(&allow->SidStart));
            if ((allow->Mask & kWriteMask) != 0) {
                if (requireAdminOnlyWrite ? !isAdminOrSystemSid(aceSid) : !isTrustedSid(aceSid, authorizedUserSid)) {
                    return false;
                }
            } else if (checkRead && (allow->Mask & kReadMask) != 0) {
                if (!isTrustedSid(aceSid, authorizedUserSid)) {
                    return false;
                }
            }
        }
    }
    return true;
}

bool securePathHandle(const std::wstring& path, bool isDirectory, bool checkRead = false,
                      const std::vector<BYTE>* userOverride = nullptr,
                      bool allowUserModify = false,
                      HANDLE* pinnedHandleOut = nullptr,
                      std::wstring* verifiedPathOut = nullptr) {
    if (pinnedHandleOut) *pinnedHandleOut = INVALID_HANDLE_VALUE;
    if (verifiedPathOut) verifiedPathOut->clear();
    if (path.empty() || fs::isPathOrAncestorReparsePoint(path)) return false;

    const bool elevated = isRunningAsSystem() || isRunningAsAdmins();
    const bool serviceReadOnlyUser = elevated && !allowUserModify;
    if (elevated) {
        fs::enableProcessPrivilege(SE_TAKE_OWNERSHIP_NAME);
        fs::enableProcessPrivilege(SE_RESTORE_NAME);
    }

    const DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT | (isDirectory ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL);
    const DWORD desired = READ_CONTROL | WRITE_DAC | (elevated ? WRITE_OWNER : 0u);
    // Omit FILE_SHARE_DELETE on directories so no concurrent caller can rename/swap the directory
    // while we verify its path, apply SetSecurityInfo on the open handle, and write child files.
    const DWORD shareMode = isDirectory
        ? (FILE_SHARE_READ | FILE_SHARE_WRITE)
        : (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    HANDLE h = CreateFileW(path.c_str(), desired, shareMode,
                           nullptr, OPEN_EXISTING, flags, nullptr);
    bool canModify = (h != INVALID_HANDLE_VALUE);
    if (!canModify) {
        if (GetLastError() != ERROR_ACCESS_DENIED) return false;
        h = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                        nullptr, OPEN_EXISTING, flags, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
    }
    struct HandleGuard {
        HANDLE h = INVALID_HANDLE_VALUE;
        ~HandleGuard() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    } guard{h};

    BY_HANDLE_FILE_INFORMATION info{};
    std::wstring verifiedPath;
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !fs::handleMatchesExpectedPath(h, path, &verifiedPath)) {
        return false;
    }
    const bool actualDir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (actualDir != isDirectory) {
        return false;
    }

    const auto userSidBytes = userOverride ? *userOverride : authorizedUserSidBytes();
    if (!canModify) {
        if (!verifyHandleSecurity(h, userSidBytes, checkRead, serviceReadOnlyUser)) {
            return false;
        }
        if (verifiedPathOut) *verifiedPathOut = std::move(verifiedPath);
        if (pinnedHandleOut) {
            *pinnedHandleOut = guard.h;
            guard.h = INVALID_HANDLE_VALUE;
        }
        return true;
    }

    const std::wstring sddl = buildPrivateSddlBytes(isDirectory, userSidBytes, serviceReadOnlyUser);
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) || !sd) {
        return false;
    }
    struct SdGuard { PSECURITY_DESCRIPTOR p; ~SdGuard() { if (p) LocalFree(p); } } sdGuard{sd};

    PACL dacl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    if (!GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) || !present || !dacl) {
        return false;
    }

    PSID adminsSid = nullptr;
    struct SidGuard { PSID s; ~SidGuard() { if (s) FreeSid(s); } } adminsGuard{nullptr};
    SECURITY_INFORMATION secInfo = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    if (elevated) {
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        if (!AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                      0, 0, 0, 0, 0, 0, &adminsSid)) {
            return false;
        }
        adminsGuard.s = adminsSid;
        secInfo |= OWNER_SECURITY_INFORMATION;
    }

    if (SetSecurityInfo(h, SE_FILE_OBJECT, secInfo, elevated ? adminsSid : nullptr, nullptr, dacl, nullptr) != ERROR_SUCCESS) {
        return false;
    }
    if (!fs::handleMatchesExpectedPath(h, path, &verifiedPath) || fs::isPathOrAncestorReparsePoint(path)) {
        return false;
    }
    if (!verifyHandleSecurity(h, userSidBytes, checkRead, serviceReadOnlyUser)) {
        return false;
    }
    if (verifiedPathOut) *verifiedPathOut = std::move(verifiedPath);
    if (pinnedHandleOut) {
        *pinnedHandleOut = guard.h;
        guard.h = INVALID_HANDLE_VALUE;
    }
    return true;
}

bool createPrivateDirectory(const std::wstring& dir) {
    if (dir.empty() || fs::isPathOrAncestorReparsePoint(dir)) return false;
    const bool elevated = isRunningAsSystem() || isRunningAsAdmins();
    const std::wstring sddl = buildPrivateSddlBytes(true, authorizedUserSidBytes(), elevated);
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr) || !sd) {
        return false;
    }
    struct SdGuard { PSECURITY_DESCRIPTOR p; ~SdGuard() { if (p) LocalFree(p); } } sdGuard{sd};

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    if (CreateDirectoryW(dir.c_str(), &sa) || GetLastError() == ERROR_ALREADY_EXISTS) {
        return !fs::isPathOrAncestorReparsePoint(dir);
    }
    auto grandParent = fs::parentPath(dir);
    if (!grandParent.empty() && grandParent != dir) {
        bool created = false;
        fs::createDirectories(grandParent, &created);
    }
    return (CreateDirectoryW(dir.c_str(), &sa) || GetLastError() == ERROR_ALREADY_EXISTS) &&
           !fs::isPathOrAncestorReparsePoint(dir);
}

bool ensurePrivateMachineDirAcl(const std::wstring& dir, const std::wstring& filePath,
                                bool checkRead = false, HANDLE* pinnedDirOut = nullptr,
                                std::wstring* verifiedDirOut = nullptr) {
    HANDLE dirHandle = INVALID_HANDLE_VALUE;
    std::wstring verifiedDir;
    if (!securePathHandle(dir, true, checkRead, nullptr, false, &dirHandle, &verifiedDir)) {
        return false;
    }
    struct DirGuard {
        HANDLE h = INVALID_HANDLE_VALUE;
        ~DirGuard() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    } dirGuard{dirHandle};

    if (!filePath.empty()) {
        const std::wstring targetPath = verifiedDir.empty() ? filePath : fs::join(verifiedDir, fs::filename(filePath));
        if (GetFileAttributesW(targetPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
            if (!securePathHandle(targetPath, false, checkRead)) {
                return false;
            }
        }
    }
    if (verifiedDirOut) *verifiedDirOut = std::move(verifiedDir);
    if (pinnedDirOut) {
        *pinnedDirOut = dirGuard.h;
        dirGuard.h = INVALID_HANDLE_VALUE;
    }
    return true;
}

std::wstring resolveSettingsPath() {
    return knownFolderPath(FOLDERID_ProgramData, nullptr);
}

std::string readFileBytes(const std::wstring& path) {
    if (path.empty() || fs::isPathOrAncestorReparsePoint(path)) return {};
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (f == INVALID_HANDLE_VALUE) return {};
    struct HandleGuard { HANDLE h; ~HandleGuard() { CloseHandle(h); } } guard{f};
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(f, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        !fs::handleMatchesExpectedPath(f, path)) {
        return {};
    }
    LARGE_INTEGER sz{};
    std::string out;
    if (GetFileSizeEx(f, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 16 * 1024 * 1024) {
        out.resize(static_cast<size_t>(sz.QuadPart));
        size_t done = 0;
        while (done < out.size()) {
            DWORD got = 0;
            DWORD want = static_cast<DWORD>(std::min<size_t>(out.size() - done, 1024u * 1024u));
            if (!ReadFile(f, out.data() + done, want, &got, nullptr) || got == 0) {
                out.resize(done);
                break;
            }
            done += got;
        }
    }
    return out;
}

std::string readSettingsBytes(const std::wstring& primary) {
    auto text = readFileBytes(primary);
    if (!text.empty()) return text;
    // One-time read fallback when migrating an older LocalAppData config into ProgramData.
    return readFileBytes(legacyUserSettingsPath());
}

} // namespace

std::wstring buildPrivateSddl(bool isDirectory, std::wstring_view userSid, bool serviceMode) {
    std::wstring sddl = isDirectory
        ? L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        : L"D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    if (!userSid.empty() && userSid != L"S-1-5-18" && isSafePrivateUserSidString(userSid)) {
        const wchar_t* rights = serviceMode ? L"0x1200a9" : L"0x1301bf";
        sddl += isDirectory ? L"(A;OICI;" : L"(A;;";
        sddl += rights;
        sddl += L";;;";
        sddl += userSid;
        sddl += L")";
    }
    return sddl;
}

bool preserveServiceUser() {
    std::lock_guard lock(gSettingsMutex);
    const auto path = resolveSettingsPath();
    auto sid = settingsAclUserSid(fs::parentPath(path));
    if (sid.empty()) sid = settingsAclUserSid(path);
    if (sid.empty()) sid = savedServiceUserSid();
    if (sid.empty()) sid = interactiveUserSid();
    if (sid.empty()) sid = authorizedUserSidBytes();
    if (sid.empty()) return false;
    if (IsWellKnownSid(sid.data(), WinLocalSystemSid)) return true;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;KA;;;SY)(A;;KA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) return false;
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    HKEY key = nullptr;
    const LONG result = RegCreateKeyExW(HKEY_LOCAL_MACHINE, kServiceUserKey, 0, nullptr, 0,
                                        KEY_SET_VALUE, &sa, &key, nullptr);
    LocalFree(sd);
    if (result != ERROR_SUCCESS) return false;
    const LONG written = RegSetValueExW(key, L"Sid", 0, REG_BINARY, sid.data(), static_cast<DWORD>(sid.size()));
    RegCloseKey(key);
    return written == ERROR_SUCCESS;
}

bool restoreServiceUserAccess() {
    std::lock_guard lock(gSettingsMutex);
    const auto sid = savedServiceUserSid();
    if (sid.empty()) return true;
    const auto path = resolveSettingsPath();
    const auto dir = fs::parentPath(path);
    if (dir.empty()) return false;
    if (GetFileAttributesW(dir.c_str()) != INVALID_FILE_ATTRIBUTES) {
        HANDLE pinnedDir = INVALID_HANDLE_VALUE;
        std::wstring verifiedDir;
        if (!securePathHandle(dir, true, true, &sid, true, &pinnedDir, &verifiedDir)) return false;
        struct DirGuard {
            HANDLE h = INVALID_HANDLE_VALUE;
            ~DirGuard() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
        } dirGuard{pinnedDir};
        const std::wstring baseDir = verifiedDir.empty() ? dir : verifiedDir;
        for (const auto& file : {fs::join(baseDir, L"settings.json"), fs::join(baseDir, L"local.key")}) {
            if (GetFileAttributesW(file.c_str()) != INVALID_FILE_ATTRIBUTES &&
                !securePathHandle(file, false, true, &sid, true)) return false;
        }
    }
    return RegDeleteKeyW(HKEY_LOCAL_MACHINE, kServiceUserKey) == ERROR_SUCCESS;
}

JsonDoc read() {
    std::lock_guard lock(gSettingsMutex);
    auto path = resolveSettingsPath();
    HANDLE pinnedDir = INVALID_HANDLE_VALUE;
    std::wstring verifiedDir;
    struct DirGuard {
        HANDLE h = INVALID_HANDLE_VALUE;
        ~DirGuard() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    } dirGuard{INVALID_HANDLE_VALUE};
    if (!path.empty()) {
        auto parent = fs::parentPath(path);
        if (isPathReparsePoint(parent) || isPathReparsePoint(path)) {
            return JsonDoc::parse("{}");
        }
        if (GetFileAttributesW(parent.c_str()) != INVALID_FILE_ATTRIBUTES) {
            if (!ensurePrivateMachineDirAcl(parent, path, false, &pinnedDir, &verifiedDir)) {
                return JsonDoc::parse("{}");
            }
            dirGuard.h = pinnedDir;
        }
    }
    const std::wstring readPath = (!verifiedDir.empty() && !path.empty())
        ? fs::join(verifiedDir, fs::filename(path))
        : path;
    auto text = readSettingsBytes(readPath);
    auto doc = JsonDoc::parse(text);
    if (doc.isObject()) return doc;
    return JsonDoc::parse("{}");
}

bool writeAtomicNoReparse(const std::wstring& path, std::string_view payload, const char* label,
                          bool applyPrivateSecurity, std::string* err) {
    const bool elevated = isRunningAsSystem() || isRunningAsAdmins();
    std::wstring fileSddl;
    if (applyPrivateSecurity) {
        fileSddl = buildPrivateSddlBytes(false, authorizedUserSidBytes(), elevated);
    }
    if (!fs::writeFileAtomicExclusiveWithSecurity(
            path, L"trtmp", payload.data(), payload.size(),
            applyPrivateSecurity ? fileSddl.c_str() : nullptr,
            applyPrivateSecurity && elevated)) {
        if (err) *err = std::string("Could not replace ") + label;
        return false;
    }
    return true;
}

bool update(const std::function<void(MutJsonVal)>& mutate, std::string* err) {
    std::lock_guard lock(gSettingsMutex);
    auto path = resolveSettingsPath();
    if (path.empty()) {
        if (err) *err = "Could not resolve settings directory";
        return false;
    }
    auto parent = fs::parentPath(path);
    if (isPathReparsePoint(parent) || isPathReparsePoint(path)) {
        if (err) *err = "Invalid settings path";
        return false;
    }
    HANDLE pinnedDir = INVALID_HANDLE_VALUE;
    std::wstring verifiedDir;
    if (!createPrivateDirectory(parent) || !ensurePrivateMachineDirAcl(parent, path, false, &pinnedDir, &verifiedDir)) {
        if (err) *err = "Could not secure settings directory";
        return false;
    }
    struct DirGuard {
        HANDLE h = INVALID_HANDLE_VALUE;
        ~DirGuard() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    } dirGuard{pinnedDir};

    const std::wstring targetPath = verifiedDir.empty() ? path : fs::join(verifiedDir, fs::filename(path));
    auto doc = MutJsonDoc::parseObjectOrEmpty(readSettingsBytes(targetPath));
    mutate(doc.root());
    std::string payload = doc.dump(true);
    payload.push_back('\n');
    if (!writeAtomicNoReparse(targetPath, payload, "settings file", true, err)) {
        return false;
    }
    if (!securePathHandle(targetPath, false)) {
        if (err) *err = "Could not secure settings file";
        return false;
    }
    return true;
}

std::string generateLocalKey() {
    uint8_t bytes[kLocalKeyBytes]{};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(kLocalKeyHexLen);
    for (uint8_t b : bytes) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

bool isValidLocalKey(std::string_view key) {
    if (key.size() != kLocalKeyHexLen) return false;
    for (unsigned char c : key) {
        const bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return true;
}

std::wstring defaultLocalKeyPath() {
    auto settingsPath = resolveSettingsPath();
    if (settingsPath.empty()) return {};
    return fs::join(fs::parentPath(settingsPath), L"local.key");
}

bool writeLocalKey(std::string_view key, const std::wstring& pathOverride, std::string* err) {
    if (!isValidLocalKey(key)) {
        if (err) *err = "Invalid local key";
        return false;
    }
    std::lock_guard lock(gSettingsMutex);
    const bool useDefaultDir = pathOverride.empty();
    const std::wstring path = useDefaultDir ? defaultLocalKeyPath() : pathOverride;
    if (path.empty()) {
        if (err) *err = "Could not resolve local key path";
        return false;
    }
    const std::wstring parent = fs::parentPath(path);
    if (parent.empty() || isPathReparsePoint(parent) || isPathReparsePoint(path)) {
        if (err) *err = "Invalid local key path";
        return false;
    }
    HANDLE pinnedDir = INVALID_HANDLE_VALUE;
    std::wstring verifiedDir;
    struct DirGuard {
        HANDLE h = INVALID_HANDLE_VALUE;
        ~DirGuard() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    } dirGuard{INVALID_HANDLE_VALUE};
    if (useDefaultDir) {
        if (!createPrivateDirectory(parent) || !ensurePrivateMachineDirAcl(parent, path, true, &pinnedDir, &verifiedDir)) {
            if (err) *err = "Could not secure local key directory";
            return false;
        }
        dirGuard.h = pinnedDir;
    } else {
        bool created = false;
        fs::createDirectories(parent, &created);
        if (isPathReparsePoint(parent)) {
            if (err) *err = "Invalid local key directory";
            return false;
        }
    }

    const std::wstring targetPath = (!verifiedDir.empty())
        ? fs::join(verifiedDir, fs::filename(path))
        : path;
    std::string payload(key);
    payload.push_back('\n');
    if (!writeAtomicNoReparse(targetPath, payload, "local key file", useDefaultDir, err)) {
        return false;
    }
    if (useDefaultDir && !securePathHandle(targetPath, false, true)) {
        if (err) *err = "Could not secure local key file";
        return false;
    }
    return true;
}

std::string readLocalKey(const std::wstring& pathOverride) {
    std::lock_guard lock(gSettingsMutex);
    const bool useDefaultDir = pathOverride.empty();
    const std::wstring path = useDefaultDir ? defaultLocalKeyPath() : pathOverride;
    if (path.empty()) return {};
    const std::wstring parent = fs::parentPath(path);
    if (parent.empty() || isPathReparsePoint(parent) || isPathReparsePoint(path)) {
        return {};
    }
    HANDLE pinnedDir = INVALID_HANDLE_VALUE;
    std::wstring verifiedDir;
    struct DirGuard {
        HANDLE h = INVALID_HANDLE_VALUE;
        ~DirGuard() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    } dirGuard{INVALID_HANDLE_VALUE};
    if (useDefaultDir && GetFileAttributesW(parent.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (!ensurePrivateMachineDirAcl(parent, path, true, &pinnedDir, &verifiedDir)) {
            return {};
        }
        dirGuard.h = pinnedDir;
    }
    const std::wstring readPath = (!verifiedDir.empty())
        ? fs::join(verifiedDir, fs::filename(path))
        : path;
    std::string raw = readFileBytes(readPath);
    while (!raw.empty() && (raw.back() == '\n' || raw.back() == '\r' ||
                            raw.back() == ' ' || raw.back() == '\t')) {
        raw.pop_back();
    }
    return isValidLocalKey(raw) ? raw : std::string{};
}

void removeLocalKey(std::string_view expectedKey, const std::wstring& pathOverride) {
    std::lock_guard lock(gSettingsMutex);
    const std::wstring path = pathOverride.empty() ? defaultLocalKeyPath() : pathOverride;
    if (path.empty() || isPathReparsePoint(path)) return;
    HANDLE h = CreateFileW(path.c_str(), DELETE | FILE_READ_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    struct HandleGuard { HANDLE h; ~HandleGuard() { CloseHandle(h); } } guard{h};
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        !fs::handleMatchesExpectedPath(h, path)) {
        return;
    }
    if (!expectedKey.empty()) {
        char buf[128]{};
        DWORD got = 0;
        if (!ReadFile(h, buf, sizeof(buf), &got, nullptr)) return;
        std::string current(buf, got);
        while (!current.empty() && (current.back() == '\n' || current.back() == '\r' ||
                                    current.back() == ' ' || current.back() == '\t')) {
            current.pop_back();
        }
        if (current.size() != expectedKey.size()) return;
        unsigned char diff = 0;
        for (size_t i = 0; i < current.size(); ++i) {
            diff |= static_cast<unsigned char>(current[i]) ^ static_cast<unsigned char>(expectedKey[i]);
        }
        if (diff != 0) return;
    }
    FILE_DISPOSITION_INFO disp{TRUE};
    SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp));
}

bool refreshLocalKeyAcl(const std::wstring& pathOverride, bool onlyIfUserChanged) {
    std::lock_guard lock(gSettingsMutex);
    static std::vector<BYTE> lastRefreshedSid;
    static bool hasRefreshedSid = false;
    const auto curSid = authorizedUserSidBytes();
    if (onlyIfUserChanged && pathOverride.empty()) {
        if (!isRunningAsSystem()) return true;
        if (hasRefreshedSid && curSid == lastRefreshedSid) return true;
    }
    const std::wstring path = pathOverride.empty() ? defaultLocalKeyPath() : pathOverride;
    if (path.empty()) return false;
    const std::wstring parent = fs::parentPath(path);
    if (parent.empty() || isPathReparsePoint(parent) || isPathReparsePoint(path)) {
        return false;
    }
    if (GetFileAttributesW(parent.c_str()) == INVALID_FILE_ATTRIBUTES) {
        return false;
    }
    const bool ok = ensurePrivateMachineDirAcl(parent, path, true);
    if (ok && pathOverride.empty()) {
        lastRefreshedSid = curSid;
        hasRefreshedSid = true;
    }
    return ok;
}

bool verifyLocalKeyAcl(const std::wstring& path, bool checkRead) {
    if (path.empty() || isPathReparsePoint(path)) return false;
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    const bool isDir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    const DWORD flags = FILE_FLAG_OPEN_REPARSE_POINT | (isDir ? FILE_FLAG_BACKUP_SEMANTICS : FILE_ATTRIBUTE_NORMAL);
    HANDLE h = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, flags, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    struct HandleGuard { HANDLE h; ~HandleGuard() { CloseHandle(h); } } guard{h};
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !fs::handleMatchesExpectedPath(h, path)) {
        return false;
    }
    const bool elevated = isRunningAsSystem() || isRunningAsAdmins();
    return verifyHandleSecurity(h, authorizedUserSidBytes(), checkRead, elevated);
}

} // namespace tv::settings
