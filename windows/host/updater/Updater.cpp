#include "Updater.h"
#include "UpdaterInternal.h"
#include "HttpClient.h"
#include "ProtectedFs.h"
#include "WinFs.h"
#include <windows.h>
#include "Json.h"
#include <algorithm>
#include <cctype>
#include <condition_variable>
#include <cstdio>
#include <cwchar>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>

namespace tv::updater {
namespace detail {

std::wstring selfExecutablePath() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    return n ? std::wstring(buf, buf + n) : std::wstring();
}

std::wstring selfExecutableDir() {
    return fs::parentPath(selfExecutablePath());
}

std::string toLowerAscii(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool isValidSha256Hex(const std::string& s) {
    if (s.size() != 64) return false;
    for (unsigned char c : s) {
        if (!std::isxdigit(c)) return false;
    }
    return true;
}

bool pathsEquivalent(const std::wstring& a, const std::wstring& b) {
    if (a.empty() || b.empty()) return false;
    if (fs::equivalent(a, b)) return true;
    auto na = fs::stripTrailingSeparators(fs::normalize(a));
    auto nb = fs::stripTrailingSeparators(fs::normalize(b));
    return _wcsicmp(na.c_str(), nb.c_str()) == 0;
}

} // namespace detail

namespace {

struct SemVer {
    int major = 0, minor = 0, patch = 0;
    std::string prerelease;
    bool valid = false;
};

SemVer parseSemVer(std::string s) {
    SemVer v;
    if (!s.empty() && (s.front() == 'v' || s.front() == 'V')) s.erase(s.begin());
    auto plus = s.find('+');
    if (plus != std::string::npos) s.erase(plus);
    auto dash = s.find('-');
    if (dash != std::string::npos) {
        v.prerelease = s.substr(dash + 1);
        s.erase(dash);
    }
    int a = 0, b = 0, c = 0;
    int count = std::sscanf(s.c_str(), "%d.%d.%d", &a, &b, &c);
    if (count < 2 || a < 0 || b < 0 || c < 0) return v;
    v.major = a;
    v.minor = b;
    v.patch = (count >= 3) ? c : 0;
    v.valid = true;
    return v;
}

bool httpGetToString(const std::wstring& url, std::string& body, std::string& error,
                     int connectTimeoutMs = 10000, int recvTimeoutMs = 15000) {
    return tv::http::getString(url, body, error, L"TailRemote-Updater/1.0",
                               L"Accept: application/json\r\nCache-Control: no-cache\r\n",
                               2 * 1024 * 1024, connectTimeoutMs, recvTimeoutMs,
                               [](const std::wstring& candidate) { return isApprovedUpdateUrlW(candidate); });
}

std::wstring regReadString(HKEY root, const wchar_t* subkey, const wchar_t* valueName) {
    DWORD size = 0;
    if (RegGetValueW(root, subkey, valueName, RRF_RT_REG_SZ, nullptr, nullptr, &size) != ERROR_SUCCESS || size == 0)
        return {};
    std::wstring out(size / sizeof(wchar_t), L'\0');
    if (RegGetValueW(root, subkey, valueName, RRF_RT_REG_SZ, nullptr, out.data(), &size) != ERROR_SUCCESS)
        return {};
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

std::string archKeyBase() {
    return "windows-x64";
}

} // namespace

bool isValidUpdateVersion(std::string_view version) {
    if (version.empty() || version.size() > 64) return false;
    size_t pos = 0;
    for (int part = 0; part < 3; ++part) {
        if (part > 0) {
            if (pos >= version.size() || version[pos] != '.') return false;
            ++pos;
        }
        size_t digits = 0;
        while (pos < version.size() && version[pos] >= '0' && version[pos] <= '9') {
            ++pos;
            ++digits;
            if (digits > 6) return false;
        }
        if (digits == 0) return false;
    }
    if (pos == version.size()) return true;
    if (version[pos] != '-') return false;
    ++pos;
    if (pos >= version.size()) return false;
    if (version[pos] == '.' || version[pos] == '-' || version.back() == '.' || version.back() == '-') {
        return false;
    }
    bool prevDot = false;
    for (; pos < version.size(); ++pos) {
        const char c = version[pos];
        const bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                        (c >= 'a' && c <= 'z') || c == '.' || c == '-';
        if (!ok) return false;
        if (c == '.') {
            if (prevDot) return false; // reject ".."
            prevDot = true;
        } else {
            prevDot = false;
        }
    }
    return true;
}

bool isApprovedUpdateUrl(std::string_view url) {
    if (url.size() <= 8 || url.size() > 8192) return false;
    for (unsigned char c : url) {
        if (c <= 0x20 || c >= 0x7f) return false;
    }
    const std::string scheme = detail::toLowerAscii(std::string(url.substr(0, 8)));
    if (scheme != "https://") return false;

    const std::string_view rest = url.substr(8);
    const size_t slash = rest.find('/');
    if (slash == std::string_view::npos || slash == 0 || slash + 1 >= rest.size()) return false;
    const std::string_view authority = rest.substr(0, slash);
    if (authority.find('@') != std::string_view::npos ||
        authority.find('\\') != std::string_view::npos ||
        authority.find('?') != std::string_view::npos ||
        authority.find('#') != std::string_view::npos) {
        return false;
    }

    std::string_view hostView = authority;
    const size_t colon = authority.find(':');
    if (colon != std::string_view::npos) {
        if (authority.substr(colon) != ":443") return false;
        hostView = authority.substr(0, colon);
    }
    if (hostView.empty()) return false;

    const std::string host = detail::toLowerAscii(std::string(hostView));
    static constexpr std::string_view kAllowedHosts[] = {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "dl.tailremote.com",
        "updates.tailremote.com",
    };
    for (const auto allowed : kAllowedHosts) {
        if (host == allowed) return true;
    }
    return false;
}

bool isApprovedUpdateUrlW(std::wstring_view url) {
    if (url.size() <= 8 || url.size() > 8192) return false;
    std::string ascii;
    ascii.reserve(url.size());
    for (wchar_t wc : url) {
        if (wc <= 0x20 || wc >= 0x7f) return false;
        ascii.push_back(static_cast<char>(wc));
    }
    return isApprovedUpdateUrl(ascii);
}

std::string queryFileVersion(const std::wstring& filePath) {
    if (filePath.empty() || fs::isReparsePoint(filePath) || !fs::isRegularFile(filePath)) return {};
    DWORD handle = 0;
    DWORD size = GetFileVersionInfoSizeW(filePath.c_str(), &handle);
    if (size == 0 || size > 4 * 1024 * 1024) return {};
    std::vector<uint8_t> buf(size);
    if (!GetFileVersionInfoW(filePath.c_str(), 0, size, buf.data())) return {};
    VS_FIXEDFILEINFO* fi = nullptr;
    UINT len = 0;
    if (!VerQueryValueW(buf.data(), L"\\", reinterpret_cast<void**>(&fi), &len) || !fi ||
        len < sizeof(VS_FIXEDFILEINFO)) {
        return {};
    }
    int major = HIWORD(fi->dwFileVersionMS);
    int minor = LOWORD(fi->dwFileVersionMS);
    int patch = HIWORD(fi->dwFileVersionLS);
    return std::to_string(major) + "." + std::to_string(minor) + "." + std::to_string(patch);
}

std::string currentVersion() {
    if (auto ver = queryFileVersion(detail::selfExecutablePath()); !ver.empty()) {
        return ver;
    }
    return "1.0.0";
}

bool isNewerVersion(const std::string& remote, const std::string& current) {
    auto r = parseSemVer(remote);
    auto c = parseSemVer(current);
    if (!r.valid || !c.valid) return false;
    if (r.major != c.major) return r.major > c.major;
    if (r.minor != c.minor) return r.minor > c.minor;
    if (r.patch != c.patch) return r.patch > c.patch;
    // Stable release > prerelease for same numeric version
    if (r.prerelease.empty() != c.prerelease.empty()) return r.prerelease.empty();
    return r.prerelease > c.prerelease;
}

bool isInstalledBuild() {
    auto dir = detail::selfExecutableDir();
    if (dir.empty()) return false;
    if (fs::exists(fs::join(dir, L"Uninstall.exe"))) return true;
    const bool elevated = fs::isCurrentProcessElevated();
    const HKEY roots[] = {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER};
    const size_t rootCount = elevated ? 1u : 2u;
    for (size_t i = 0; i < rootCount; ++i) {
        HKEY root = roots[i];
        auto loc = regReadString(root, L"Software\\TailRemote", L"InstallLocation");
        if (!loc.empty() && detail::pathsEquivalent(loc, dir)) return true;
        auto uninst = regReadString(root, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\TailRemote", L"InstallLocation");
        if (!uninst.empty() && detail::pathsEquivalent(uninst, dir)) return true;
    }
    return false;
}

CheckResult checkForUpdates(const std::string& resolvedLang, bool manual,
                            const std::string& skippedVersion,
                            const std::wstring& manifestUrlOverride) {
    CheckResult res;
    res.currentVersion = currentVersion();

    std::string body, err;
    const std::wstring url = manifestUrlOverride.empty() ? std::wstring(kManifestUrl) : manifestUrlOverride;
    if (!isApprovedUpdateUrlW(url)) {
        res.error = "Invalid update manifest URL";
        return res;
    }
    if (!httpGetToString(url, body, err)) {
        res.error = err;
        return res;
    }

    auto doc = JsonDoc::parse(body);
    auto j = doc.root();
    if (!j.isObject()) {
        res.error = "Invalid update manifest";
        return res;
    }

    auto platforms = j["platforms"];
    if (!platforms.isObject()) {
        res.error = "Manifest missing platforms section";
        return res;
    }

    auto trimWS = [](std::string s) {
        const auto first = s.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) return std::string{};
        return s.substr(first, s.find_last_not_of(" \t\r\n") - first + 1);
    };
    const std::string topVer = trimWS(j.str("version"));

    const std::string baseKey = archKeyBase();
    const std::string setupKey = baseKey + "-setup";
    const bool installed = isInstalledBuild();

    JsonVal plat;
    bool chosenSetup = false;
    if (installed && platforms[setupKey].isObject()) {
        plat = platforms[setupKey];
        chosenSetup = true;
    } else if (platforms[baseKey].isObject()) {
        plat = platforms[baseKey];
        chosenSetup = false;
    } else if (platforms[setupKey].isObject()) {
        plat = platforms[setupKey];
        chosenSetup = true;
    } else {
        if (topVer.empty() || !isValidUpdateVersion(topVer)) {
            res.error = "Invalid update manifest";
            return res;
        }
        res.ok = true;
        return res;
    }

    std::string remoteVer = trimWS(plat.str("version"));
    if (remoteVer.empty()) remoteVer = topVer;
    if (!isValidUpdateVersion(remoteVer)) {
        res.error = "Invalid update version in manifest";
        return res;
    }

    res.ok = true;
    if (!isNewerVersion(remoteVer, res.currentVersion)) {
        return res;
    }
    if (!manual && !skippedVersion.empty() && remoteVer == skippedVersion) {
        return res;
    }

    std::vector<std::string> urls;
    plat["urls"].forEachArray([&](JsonVal u) {
        if (u.isString()) {
            auto s = u.str();
            if (isApprovedUpdateUrl(s)) urls.push_back(std::move(s));
        }
    });
    std::string sha = plat.str("sha256");
    if (urls.empty() || !detail::isValidSha256Hex(sha)) {
        res.ok = false;
        res.error = "Manifest platform entry is incomplete";
        return res;
    }

    std::string notes;
    if (auto i18nNotes = j["notesI18n"]; i18nNotes.isObject()) {
        if (auto localized = i18nNotes[resolvedLang]; localized.isString())
            notes = localized.str();
    }
    if (notes.empty()) notes = j.str("notes");

    res.updateAvailable = true;
    res.info.version = std::move(remoteVer);
    res.info.notes = std::move(notes);
    res.info.urls = std::move(urls);
    res.info.sha256 = detail::toLowerAscii(std::move(sha));
    res.info.isSetup = chosenSetup;
    return res;
}

struct RemoteManager::Impl {
    mutable std::mutex mutex;
    std::condition_variable callbackCv;
    StateCallback onStateChanged;
    int activeCallbacks = 0;
    RemoteSnapshot state;
    std::optional<UpdateInfo> lastAvailable;
    bool checking = false;
    bool installPending = false;
    std::string lastLanguage = "en";
    ULONGLONG lastCheckedAtMs = 0;

    Impl() {
        state.current = currentVersion();
    }

    RemoteSnapshot snapshotLocked() const {
        auto snap = state;
        if (installPending) {
            snap.phase = RemotePhase::Downloading;
            snap.progress = 0.0;
            snap.error.clear();
        }
        return snap;
    }

    void notify(const RemoteSnapshot& snap) {
        StateCallback cb;
        RemoteSnapshot published;
        {
            std::lock_guard lock(mutex);
            if (!onStateChanged) return;
            cb = onStateChanged;
            published = installPending ? snapshotLocked() : snap;
            ++activeCallbacks;
        }
        auto& active = activeNotifyStack();
        active.push_back(this);
        struct Guard {
            Impl* self;
            ~Guard() {
                auto& s = activeNotifyStack();
                for (auto it = s.rbegin(); it != s.rend(); ++it) {
                    if (*it == self) {
                        s.erase(std::next(it).base());
                        break;
                    }
                }
                std::lock_guard lock(self->mutex);
                --self->activeCallbacks;
                self->callbackCv.notify_all();
            }
        } guard{this};
        cb(published);
    }

    static std::vector<const Impl*>& activeNotifyStack() {
        thread_local std::vector<const Impl*> stack;
        return stack;
    }
};

RemoteManager::RemoteManager() : impl_(std::make_shared<Impl>()) {}
RemoteManager::~RemoteManager() {
    if (impl_) setOnStateChanged(nullptr);
}

void RemoteManager::setOnStateChanged(StateCallback cb) {
    std::unique_lock lock(impl_->mutex);
    impl_->onStateChanged = std::move(cb);
    if (!impl_->onStateChanged) {
        for (const Impl* p : Impl::activeNotifyStack()) {
            if (p == impl_.get()) return;
        }
        impl_->callbackCv.wait(lock, [&] { return impl_->activeCallbacks == 0; });
    }
}

RemoteSnapshot RemoteManager::snapshot() const {
    std::lock_guard lock(impl_->mutex);
    return impl_->snapshotLocked();
}

void RemoteManager::checkIfStale(const std::string& resolvedLang, const std::string& skippedVersion,
                                 uint64_t minIntervalMs) {
    {
        std::lock_guard lock(impl_->mutex);
        const ULONGLONG now = GetTickCount64();
        if (impl_->lastCheckedAtMs != 0 && (now - impl_->lastCheckedAtMs) < minIntervalMs) {
            return;
        }
    }
    checkAsync(resolvedLang, skippedVersion);
}

void RemoteManager::checkAsync(const std::string& resolvedLang, const std::string& skippedVersion) {
    {
        std::lock_guard lock(impl_->mutex);
        if (impl_->checking || impl_->installPending ||
            impl_->state.phase == RemotePhase::Downloading ||
            impl_->state.phase == RemotePhase::Verifying ||
            impl_->state.phase == RemotePhase::Installing) {
            return;
        }
        impl_->checking = true;
        impl_->lastLanguage = resolvedLang;
        impl_->lastCheckedAtMs = GetTickCount64();
    }
    std::weak_ptr<Impl> weak = impl_;
    std::thread([weak, resolvedLang, skippedVersion] {
        auto res = checkForUpdates(resolvedLang, false, skippedVersion);
        auto impl = weak.lock();
        if (!impl) return;
        RemoteSnapshot snap;
        bool changed = false;
        {
            std::lock_guard lock(impl->mutex);
            impl->checking = false;
            impl->callbackCv.notify_all();
            if (impl->state.phase == RemotePhase::Downloading ||
                impl->state.phase == RemotePhase::Verifying ||
                impl->state.phase == RemotePhase::Installing) {
                return;
            }
            if (res.ok && res.updateAvailable) {
                const bool same = impl->state.phase == RemotePhase::Available &&
                                  impl->state.available == res.info.version &&
                                  impl->state.notes == res.info.notes;
                impl->lastAvailable = res.info;
                impl->state.current = res.currentVersion;
                impl->state.available = res.info.version;
                impl->state.notes = res.info.notes;
                impl->state.phase = RemotePhase::Available;
                impl->state.progress = 0.0;
                impl->state.error.clear();
                changed = !same;
            } else if (res.ok && !res.updateAvailable && impl->state.phase != RemotePhase::Idle) {
                impl->lastAvailable.reset();
                impl->state.available.clear();
                impl->state.notes.clear();
                impl->state.phase = RemotePhase::Idle;
                impl->state.progress = 0.0;
                impl->state.error.clear();
                changed = true;
            }
            snap = impl->snapshotLocked();
        }
        if (changed) impl->notify(snap);
    }).detach();
}

CheckResult RemoteManager::checkNow(const std::string& resolvedLang, bool manual,
                                    const std::string& skippedVersion) {
    {
        std::unique_lock lock(impl_->mutex);
        impl_->callbackCv.wait(lock, [&] { return !impl_->checking; });
        impl_->checking = true;
        impl_->lastLanguage = resolvedLang;
        impl_->lastCheckedAtMs = GetTickCount64();
    }
    auto res = checkForUpdates(resolvedLang, manual, skippedVersion);
    RemoteSnapshot snap;
    bool changed = false;
    {
        std::lock_guard lock(impl_->mutex);
        impl_->checking = false;
        impl_->callbackCv.notify_all();
        if (impl_->state.phase != RemotePhase::Downloading &&
            impl_->state.phase != RemotePhase::Verifying &&
            impl_->state.phase != RemotePhase::Installing) {
            if (res.ok && res.updateAvailable) {
                const bool same = impl_->state.phase == RemotePhase::Available &&
                                  impl_->state.available == res.info.version &&
                                  impl_->state.notes == res.info.notes;
                impl_->lastAvailable = res.info;
                impl_->state.current = res.currentVersion;
                impl_->state.available = res.info.version;
                impl_->state.notes = res.info.notes;
                impl_->state.phase = RemotePhase::Available;
                impl_->state.progress = 0.0;
                impl_->state.error.clear();
                changed = !same;
            } else if (res.ok && !res.updateAvailable && impl_->state.phase != RemotePhase::Idle) {
                impl_->lastAvailable.reset();
                impl_->state.available.clear();
                impl_->state.notes.clear();
                impl_->state.phase = RemotePhase::Idle;
                impl_->state.progress = 0.0;
                impl_->state.error.clear();
                changed = true;
            }
        }
        snap = impl_->snapshotLocked();
    }
    if (changed) impl_->notify(snap);
    return res;
}

bool RemoteManager::installAvailable(bool relaunchPanel,
                                     unsigned long panelPid,
                                     const std::string& manualRefreshLang) {
    std::string refreshLanguage;
    RemoteSnapshot pending;
    {
        std::lock_guard lock(impl_->mutex);
        if (impl_->installPending || impl_->state.phase == RemotePhase::Downloading ||
            impl_->state.phase == RemotePhase::Verifying ||
            impl_->state.phase == RemotePhase::Installing) {
            return true;
        }
        if ((impl_->state.phase != RemotePhase::Available && impl_->state.phase != RemotePhase::Error &&
             manualRefreshLang.empty()) ||
            (!impl_->lastAvailable && manualRefreshLang.empty())) {
            return false;
        }
        refreshLanguage = manualRefreshLang.empty() ? impl_->lastLanguage : manualRefreshLang;
        impl_->installPending = true;
        pending = impl_->snapshotLocked();
    }
    impl_->notify(pending);

    std::weak_ptr<Impl> weak = impl_;
    std::thread([weak, relaunchPanel, panelPid, refreshLanguage] {
        UpdateInfo release;
        RemoteSnapshot snap;
        bool needsManualRefresh;
        {
            auto impl = weak.lock();
            if (!impl) return;
            std::unique_lock lock(impl->mutex);
            impl->callbackCv.wait(lock, [&] { return !impl->checking; });
            needsManualRefresh = !impl->lastAvailable || impl->lastCheckedAtMs == 0 ||
                                 GetTickCount64() - impl->lastCheckedAtMs >= 60000;
            if (impl->lastAvailable) release = *impl->lastAvailable;
            impl->installPending = false;
            impl->state.available = release.version;
            impl->state.notes = release.notes;
            impl->state.phase = RemotePhase::Downloading;
            impl->state.progress = 0.0;
            impl->state.error.clear();
            snap = impl->state;
        }
        if (auto impl = weak.lock()) impl->notify(snap);
        auto emitPhase = [&](RemotePhase phase, double progress, const std::string& err) {
            auto impl = weak.lock();
            if (!impl) return;
            RemoteSnapshot s;
            {
                std::lock_guard lock(impl->mutex);
                impl->state.phase = phase;
                impl->state.progress = progress;
                impl->state.error = err;
                s = impl->state;
            }
            impl->notify(s);
        };

        if (needsManualRefresh) {
            auto check = checkForUpdates(refreshLanguage, true, "");
            auto impl = weak.lock();
            if (!impl) return;
            {
                std::lock_guard lock(impl->mutex);
                impl->lastCheckedAtMs = GetTickCount64();
                if (check.ok && check.updateAvailable) {
                    release = check.info;
                    impl->lastAvailable = release;
                    impl->state.available = release.version;
                    impl->state.notes = release.notes;
                } else if (check.ok) {
                    impl->lastAvailable.reset();
                    impl->state = RemoteSnapshot{};
                    impl->state.current = check.currentVersion;
                }
            }
            if (check.ok && !check.updateAvailable) {
                RemoteSnapshot idle;
                { std::lock_guard lock(impl->mutex); idle = impl->state; }
                impl->notify(idle);
                return;
            }
            emitPhase(RemotePhase::Downloading, 0.0, {});
        }

        if (release.urls.empty()) {
            emitPhase(RemotePhase::Error, 0.0, "No update available.");
            return;
        }
        auto res = downloadAndApplyUpdate(
            release,
            relaunchPanel,
            panelPid,
            [&](ApplyStage stage) {
                if (stage == ApplyStage::Downloading) {
                    emitPhase(RemotePhase::Downloading, 0.0, {});
                } else if (stage == ApplyStage::Verifying) {
                    emitPhase(RemotePhase::Verifying, 1.0, {});
                } else if (stage == ApplyStage::Installing) {
                    emitPhase(RemotePhase::Installing, 1.0, {});
                    // Flush state before restart.
                    Sleep(150);
                }
            },
            [&](double progress) {
                auto impl = weak.lock();
                if (!impl) return;
                RemoteSnapshot s;
                {
                    std::lock_guard lock(impl->mutex);
                    if (impl->state.phase != RemotePhase::Downloading) return;
                    impl->state.progress = std::clamp(progress, 0.0, 1.0);
                    s = impl->state;
                }
                impl->notify(s);
            });

        if (!res.ok) {
            emitPhase(RemotePhase::Error, 0.0, res.error.empty() ? "Update failed." : res.error);
        }
    }).detach();
    return true;
}

} // namespace tv::updater
