#include "InstallerInternal.h"
#include "LzmaBcj.h"
#include "TarUnpack.h"
#include "ProtectedFs.h"
#include "WinFs.h"
#include "updater/Updater.h"
#include <windows.h>
#include <cstdint>
#include <utility>
#include <vector>

namespace installer {
namespace fs = tv::fs;
constexpr int kPayloadResId = 201;

namespace {

bool shouldRequireInstallerSignature() {
    // Reject unsigned payloads whenever elevated or in release/default builds.
    return tv::updater::requireAuthenticodeVerification() || isElevated();
}

tv::updater::SignerIdentity querySelfSignerIfSigned() {
    const std::wstring selfExe = selfPath();
    if (!selfExe.empty() && tv::updater::isAuthenticodeSigned(selfExe)) {
        return tv::updater::queryAuthenticodeSigner(selfExe);
    }
    return {};
}

std::wstring resolvePayloadRootInStage(const std::wstring &stageDir) {
    const std::wstring nested = fs::join(stageDir, L"TailRemote");
    if (fs::isRegularFile(fs::join(nested, L"TailRemote.exe")) && !fs::isReparsePoint(nested)) {
        return nested;
    }
    return stageDir;
}

} // namespace

bool extractProtectedPayloadFromSetupExe(const std::wstring &setupExePath,
                                         std::wstring &stageDirOut,
                                         std::wstring &errOut,
                                         DWORD *winErrOut) {
    if (winErrOut) *winErrOut = 0;
    stageDirOut.clear();
    if (setupExePath.empty() || fs::isPathOrAncestorReparsePoint(setupExePath) ||
        fs::isReparsePoint(setupExePath) || !fs::isRegularFile(setupExePath)) {
        if (winErrOut) *winErrOut = ERROR_ACCESS_DENIED;
        errOut = L"Could not open the installer package.";
        return false;
    }

    // Copy setup.exe into an admin-only staging directory BEFORE verifying or reading resources
    // so an unprivileged process cannot rename-swap the file after signature verification (TOCTOU).
    DWORD verifyStageErr = 0;
    const std::wstring verifyDir = fs::createProtectedStagingDir(L"TailRemote-setup-verify", true, &verifyStageErr);
    if (verifyDir.empty()) {
        if (winErrOut) *winErrOut = verifyStageErr;
        errOut = L"Could not prepare the install folder.";
        return false;
    }
    struct DirCleanup {
        std::wstring dir;
        ~DirCleanup() { if (!dir.empty()) fs::removeAll(dir); }
    } verifyDirGuard{verifyDir};

    const std::wstring stagedSetupExe = fs::join(verifyDir, L"setup.exe");
    if (!fs::copyFileNoReparse(setupExePath, stagedSetupExe)) {
        if (winErrOut) *winErrOut = GetLastError();
        errOut = L"Could not open the installer package.";
        return false;
    }

    const bool requireSig = shouldRequireInstallerSignature();
    const auto selfSigner = querySelfSignerIfSigned();
    if (requireSig && !tv::updater::verifyTrustedUpdateBinary(stagedSetupExe, selfSigner)) {
        if (winErrOut) *winErrOut = static_cast<DWORD>(TRUST_E_NOSIGNATURE);
        errOut = L"The installer package signature could not be verified.";
        return false;
    }

    HMODULE mod = LoadLibraryExW(stagedSetupExe.c_str(), nullptr,
                                 LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE);
    if (!mod) {
        DWORD err = GetLastError();
        if (winErrOut) *winErrOut = err;
        errOut = L"Could not open the installer package.";
        return false;
    }
    struct ModuleGuard {
        HMODULE h = nullptr;
        ~ModuleGuard() { if (h) FreeLibrary(h); }
    } modGuard{mod};
    HRSRC res = FindResourceW(mod, MAKEINTRESOURCEW(kPayloadResId), RT_RCDATA);
    HGLOBAL loaded = res ? LoadResource(mod, res) : nullptr;
    DWORD resSize = res ? SizeofResource(mod, res) : 0;
    const void *resData = loaded ? LockResource(loaded) : nullptr;
    if (!resData || resSize == 0) {
        errOut = L"Could not unpack the installer files.";
        return false;
    }

    TrLzmaHeader hdr{};
    if (!TrLzmaParseHeader(static_cast<const uint8_t *>(resData), resSize, &hdr)) {
        errOut = L"Could not unpack the installer files.";
        return false;
    }
    std::vector<uint8_t> tarData(static_cast<size_t>(hdr.uncompressedSize));
    std::vector<uint16_t> workspace((hdr.probsBytes + 1u) / sizeof(uint16_t));
    int okDecomp = TrLzmaBcjDecode(static_cast<const uint8_t *>(resData), resSize,
                                   tarData.data(), tarData.size(),
                                   workspace.data(), workspace.size() * sizeof(uint16_t));
    FreeLibrary(modGuard.h);
    modGuard.h = nullptr;
    if (!okDecomp) {
        errOut = L"Could not unpack the installer files.";
        return false;
    }
    SIZE_T actualSize = tarData.size();

    DWORD createErr = 0;
    std::wstring stageDir = fs::createProtectedStagingDir(L"TailRemote-elev", true, &createErr);
    if (stageDir.empty()) {
        if (winErrOut) *winErrOut = createErr;
        errOut = L"Could not prepare the install folder.";
        return false;
    }
    if (!TrTarExtractStrict(tarData.data(), actualSize, stageDir.c_str(), winErrOut) ||
        fs::hasReparsePointInTree(stageDir)) {
        errOut = L"Could not unpack the installer files.";
        fs::removeAll(stageDir);
        return false;
    }

    // Verify every extracted executable (.exe, .com, .dll) inside our admin-only staging directory.
    const std::wstring payloadRoot = resolvePayloadRootInStage(stageDir);
    if (!tv::updater::verifyPayloadDirectory(payloadRoot, requireSig, selfSigner)) {
        if (winErrOut) *winErrOut = static_cast<DWORD>(TRUST_E_NOSIGNATURE);
        errOut = L"The installer files failed signature verification.";
        fs::removeAll(stageDir);
        return false;
    }

    stageDirOut = std::move(stageDir);
    return true;
}

bool stageProtectedPayloadFromDir(const std::wstring &rawPayloadDir,
                                  std::wstring &stageDirOut,
                                  std::wstring &errOut,
                                  DWORD *winErrOut) {
    if (winErrOut) *winErrOut = 0;
    stageDirOut.clear();
    if (rawPayloadDir.empty() || !fs::isAbsolute(rawPayloadDir) ||
        fs::isPathOrAncestorReparsePoint(rawPayloadDir) || !fs::isDirectory(rawPayloadDir) ||
        fs::hasReparsePointInTree(rawPayloadDir)) {
        if (winErrOut) *winErrOut = ERROR_ACCESS_DENIED;
        errOut = L"The installer files are invalid.";
        return false;
    }

    std::wstring srcRoot = resolvePayloadRootInStage(rawPayloadDir);
    if (fs::isPathOrAncestorReparsePoint(srcRoot) || !fs::isRegularFile(fs::join(srcRoot, L"TailRemote.exe"))) {
        if (winErrOut) *winErrOut = ERROR_FILE_NOT_FOUND;
        errOut = L"The installer files are incomplete.";
        return false;
    }

    // Copy the untrusted payload directory into an admin-only staging directory FIRST so TOCTOU swaps are impossible.
    DWORD createErr = 0;
    std::wstring stageDir = fs::createProtectedStagingDir(L"TailRemote-elev-payload", true, &createErr);
    if (stageDir.empty()) {
        if (winErrOut) *winErrOut = createErr;
        errOut = L"Could not prepare the install folder.";
        return false;
    }

    constexpr size_t kMaxPayloadFiles = 1024;
    constexpr uint64_t kMaxPayloadBytes = 128ULL * 1024ULL * 1024ULL;
    size_t fileCount = 0;
    uint64_t totalBytes = 0;
    bool copyOk = true;
    DWORD enumErr = 0;

    const bool enumOk = fs::forEachRecursive(srcRoot, [&](const fs::DirEntry &entry) {
        if (entry.isReparsePoint() || !fs::isSafeRelative(entry.relPath)) {
            copyOk = false;
            return false;
        }
        const std::wstring dst = fs::join(stageDir, entry.relPath);
        if (entry.isDirectory()) {
            if (!fs::createDirectories(dst) || fs::isReparsePoint(dst)) {
                copyOk = false;
                return false;
            }
            return true;
        }
        if (++fileCount > kMaxPayloadFiles) {
            copyOk = false;
            return false;
        }
        uint64_t fSize = 0;
        if (!fs::fileSize(entry.path, fSize) || fSize > kMaxPayloadBytes - totalBytes) {
            copyOk = false;
            return false;
        }
        totalBytes += fSize;
        if (!fs::createDirectories(fs::parentPath(dst)) || fs::isPathOrAncestorReparsePoint(fs::parentPath(dst))) {
            copyOk = false;
            return false;
        }
        if (!fs::copyFileNoReparse(entry.path, dst)) {
            copyOk = false;
            return false;
        }
        return true;
    }, &enumErr);

    if (!enumOk || !copyOk || fs::hasReparsePointInTree(stageDir)) {
        if (winErrOut) *winErrOut = enumErr ? enumErr : ERROR_ACCESS_DENIED;
        errOut = L"Could not unpack the installer files.";
        fs::removeAll(stageDir);
        return false;
    }

    // Verify every .exe/.com/.dll in the admin-only staged copy against Authenticode + pinned publisher.
    const bool requireSig = shouldRequireInstallerSignature();
    const auto selfSigner = querySelfSignerIfSigned();
    if (!tv::updater::verifyPayloadDirectory(stageDir, requireSig, selfSigner)) {
        if (winErrOut) *winErrOut = static_cast<DWORD>(TRUST_E_NOSIGNATURE);
        errOut = L"The installer files failed signature verification.";
        fs::removeAll(stageDir);
        return false;
    }

    stageDirOut = std::move(stageDir);
    return true;
}

} // namespace installer
