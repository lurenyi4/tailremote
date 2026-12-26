#include <winsock2.h>
#include "HostInternal.h"
#include "WinFs.h"
#include <bcrypt.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <winsvc.h>
#include <algorithm>
#include <cctype>
#include <vector>

namespace tv::host_detail {
using Clock = std::chrono::steady_clock;

static std::string trim(std::string s) {
    auto start = s.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return {};
    return s.substr(start, s.find_last_not_of(" \t\r\n") - start + 1);
}
static std::string toLowerCopy(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
std::string peerIP(const Req& req) {
    auto chain = req.get_header_value("X-Forwarded-For");
    auto pos = chain.find_last_of(',');
    if (pos != std::string::npos) chain.erase(0, pos + 1);
    return trim(chain);
}
std::string directPeerIP(const Req& req) {
    return req.remote_addr.empty() ? "unknown" : req.remote_addr;
}
static bool extractDirectCookie(const Req& req, std::string& out) {
    if (!req.has_header("Cookie")) return false;
    std::string header = req.get_header_value("Cookie");
    size_t pos = 0;
    while (pos <= header.size()) {
        size_t semi = header.find(';', pos);
        std::string part = trim(header.substr(pos, semi == std::string::npos ? std::string::npos : semi - pos));
        auto eq = part.find('=');
        if (eq != std::string::npos && part.substr(0, eq) == "tr_direct") {
            out = part.substr(eq + 1);
            return true;
        }
        if (semi == std::string::npos) break;
        pos = semi + 1;
    }
    return false;
}

namespace {
constexpr size_t kDirectSessionBytes = 32;
constexpr size_t kDirectSessionHexLen = kDirectSessionBytes * 2;
constexpr size_t kMaxTrackedAuthPeers = 256;
constexpr size_t kPerIpFailureThreshold = 5;
constexpr size_t kGlobalFailureThreshold = 30;
constexpr auto kFailureWindow = std::chrono::seconds(60);
constexpr auto kLockoutDecayWindow = std::chrono::hours(2);
constexpr int kBaseLockoutSeconds = 60;
constexpr int kMaxLockoutSeconds = 3600;

std::string generateDirectSessionToken() {
    uint8_t bytes[kDirectSessionBytes]{};
    if (BCryptGenRandom(nullptr, bytes, sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        return {};
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(kDirectSessionHexLen);
    for (uint8_t b : bytes) {
        out.push_back(kHex[b >> 4]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

std::string issueDirectSessionLocked(DirectSessionStore& store, Clock::time_point now) {
    std::string tok = generateDirectSessionToken();
    if (tok.empty()) return {};
    if (store.sessions.size() >= DirectSessionStore::kMaxSessions) {
        auto oldest = store.sessions.begin();
        for (auto it = store.sessions.begin(); it != store.sessions.end(); ++it) {
            if (it->lastUsedAt < oldest->lastUsedAt) oldest = it;
        }
        store.sessions.erase(oldest);
    }
    store.sessions.push_back({tok, now, now});
    return tok;
}

bool validateDirectSessionLocked(DirectSessionStore& store, std::string_view cookieVal, Clock::time_point now) {
    if (cookieVal.size() != kDirectSessionHexLen) return false;
    size_t matchedIdx = store.sessions.size();
    for (size_t i = 0; i < store.sessions.size(); ++i) {
        if (constantTimeEqual(store.sessions[i].token, cookieVal)) {
            matchedIdx = i;
        }
    }
    if (matchedIdx < store.sessions.size()) {
        store.sessions[matchedIdx].lastUsedAt = now;
        return true;
    }
    return false;
}

bool isCrossSiteApiRequest(const Req& r) {
    if (!r.path.starts_with("/api/")) return false;
    const std::string fetchSite = toLowerCopy(trim(r.get_header_value("Sec-Fetch-Site")));
    return fetchSite == "cross-site" || fetchSite == "cross-origin";
}

void replyAuthError(Res& res, std::string_view msg, int status, int retryAfter = 0) {
    if (retryAfter > 0) res.set_header("Retry-After", std::to_string(retryAfter));
    auto doc = MutJsonDoc::object();
    doc.root().set("error", msg).set("authRequired", true);
    reply(res, doc, status);
}

int lockoutDurationSeconds(int lockouts) {
    if (lockouts <= 1) return kBaseLockoutSeconds;
    const int shift = std::min(lockouts - 1, 6);
    const int sec = kBaseLockoutSeconds << shift;
    return std::min(sec, kMaxLockoutSeconds);
}

int remainingSeconds(Clock::time_point now, Clock::time_point until) {
    if (now >= until) return 0;
    const auto remMs = std::chrono::duration_cast<std::chrono::milliseconds>(until - now).count();
    long long remSec = (remMs + 999) / 1000;
    if (remSec < 1) remSec = 1;
    if (remSec > kMaxLockoutSeconds) remSec = kMaxLockoutSeconds;
    return static_cast<int>(remSec);
}

void pruneExpiredPeersLocked(AuthFailures& authFailures, Clock::time_point now) {
    for (auto it = authFailures.byPeer.begin(); it != authFailures.byPeer.end();) {
        std::erase_if(it->second.failures, [&](const auto& t) { return now - t >= kFailureWindow; });
        const bool unlocked = now >= it->second.lockedUntil;
        const bool decayed = (it->second.lockouts == 0) || (now - it->second.lastSeen >= kLockoutDecayWindow);
        if (it->second.failures.empty() && unlocked && decayed) {
            it = authFailures.byPeer.erase(it);
        } else {
            ++it;
        }
    }
}

void clearAuthFailuresLocked(AuthFailures& authFailures, const std::string& peer) {
    authFailures.byPeer.erase(peer);
}

bool originMatches(const std::string& actual, const std::string& expected) {
    return !actual.empty() && toLowerCopy(actual) == toLowerCopy(expected);
}
std::string makeDirectCookie(const std::string& token, bool secure) {
    std::string c = "tr_direct=" + token + "; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000";
    if (secure) c += "; Secure";
    return c;
}
std::string makeClearDirectCookie(bool secure) {
    std::string c = "tr_direct=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0";
    if (secure) c += "; Secure";
    return c;
}
bool isLoopbackPeerSystemTailscaled(int clientPort, int serverPort) {
    if (clientPort <= 0 || clientPort > 65535 || serverPort <= 0 || serverPort > 65535) return false;
    ULONG size = 0;
    if (GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) !=
            ERROR_INSUFFICIENT_BUFFER ||
        size == 0) {
        return false;
    }
    std::vector<BYTE> buf(size);
    if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_CONNECTIONS, 0) != NO_ERROR) {
        return false;
    }
    const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(buf.data());
    const DWORD loopbackNet = htonl(INADDR_LOOPBACK);
    const u_short clientPortNet = htons(static_cast<u_short>(clientPort));
    const u_short serverPortNet = htons(static_cast<u_short>(serverPort));
    DWORD peerPid = 0;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const auto& row = table->table[i];
        if (row.dwLocalAddr == loopbackNet && row.dwRemoteAddr == loopbackNet &&
            static_cast<u_short>(row.dwLocalPort) == clientPortNet &&
            static_cast<u_short>(row.dwRemotePort) == serverPortNet) {
            peerPid = row.dwOwningPid;
            break;
        }
    }
    if (peerPid == 0) return false;

    // Query SCM for the running Tailscale service PID first.
    DWORD servicePid = 0;
    if (SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)) {
        if (SC_HANDLE svc = OpenServiceW(scm, L"Tailscale", SERVICE_QUERY_STATUS)) {
            SERVICE_STATUS_PROCESS ssp{};
            DWORD needed = 0;
            if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp),
                                     sizeof(ssp), &needed) &&
                ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId != 0) {
                servicePid = ssp.dwProcessId;
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    if (servicePid != 0 && servicePid == peerPid) return true;

    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, peerPid);
    if (!proc) {
        // Match LocalSystem tailscaled.exe child workers of the SCM service PID.
        if (GetLastError() != ERROR_ACCESS_DENIED || servicePid == 0) return false;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        bool matchedSubproc = false;
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == peerPid) {
                    matchedSubproc = (pe.th32ParentProcessID == servicePid &&
                                      _wcsicmp(pe.szExeFile, L"tailscaled.exe") == 0);
                    break;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        return matchedSubproc;
    }
    wchar_t imgBuf[MAX_PATH]{};
    DWORD imgLen = ARRAYSIZE(imgBuf);
    bool imageOk = false;
    if (QueryFullProcessImageNameW(proc, 0, imgBuf, &imgLen)) {
        auto imgName = fs::filename(std::wstring_view(imgBuf, imgLen));
        imageOk = (_wcsicmp(imgName.c_str(), L"tailscaled.exe") == 0);
    }
    bool isSystem = false;
    if (imageOk) {
        HANDLE tok = nullptr;
        if (OpenProcessToken(proc, TOKEN_QUERY, &tok)) {
            DWORD tokSize = 0;
            GetTokenInformation(tok, TokenUser, nullptr, 0, &tokSize);
            if (tokSize > 0) {
                std::vector<BYTE> tokBuf(tokSize);
                if (GetTokenInformation(tok, TokenUser, tokBuf.data(), tokSize, &tokSize)) {
                    const auto* user = reinterpret_cast<const TOKEN_USER*>(tokBuf.data());
                    isSystem = user->User.Sid && IsWellKnownSid(user->User.Sid, WinLocalSystemSid);
                }
            }
            CloseHandle(tok);
        }
    }
    CloseHandle(proc);
    return imageOk && isSystem;
}

bool checkBodyLimit(const Req& r, Res& res) {
    if (r.method == "GET" || r.method == "HEAD" || r.path == "/api/files/upload") return true;
    if (r.has_header("Transfer-Encoding") && !trim(r.get_header_value("Transfer-Encoding")).empty()) {
        replyError(res, "Chunked transfer encoding is not supported on this endpoint", 411);
        return false;
    }
    const size_t limit = r.path == "/api/clipboard" ? (4 * 1024 * 1024) : (512 * 1024);
    if (r.contentLength > limit) {
        replyError(res, "Request body too large", 413);
        return false;
    }
    return true;
}

enum class DirectAuthResult { Wrong, Ok, RateLimited, Error };

DirectAuthResult attemptDirectTokenAuth(HostState& state, const std::string& peer,
                                        const std::string& candidate, int& retryAfterOut,
                                        std::string& sessionTokenOut) {
    const auto now = Clock::now();
    std::lock_guard lock(state.mutex);
    retryAfterOut = directAuthRateLimitRetryAfterLocked(state.authFailures, peer, now);
    if (retryAfterOut > 0) return DirectAuthResult::RateLimited;
    if (directTokenMatches(candidate, state.directCfg.token)) {
        std::string sessionToken = issueDirectSessionLocked(state.directSessions, now);
        if (sessionToken.empty()) return DirectAuthResult::Error;
        clearAuthFailuresLocked(state.authFailures, peer);
        sessionTokenOut = std::move(sessionToken);
        return DirectAuthResult::Ok;
    }
    directAuthRecordFailureLocked(state.authFailures, peer, now);
    return DirectAuthResult::Wrong;
}
} // namespace

bool isDirectSessionCookieValidLocked(const Req& req, HostState& state) {
    if (state.directCfg.token.empty()) return false;
    std::string val;
    if (!extractDirectCookie(req, val)) return false;
    return validateDirectSessionLocked(state.directSessions, val, Clock::now());
}

int directAuthRateLimitRetryAfterLocked(AuthFailures& authFailures,
                                        const std::string& peer,
                                        Clock::time_point now) {
    int retry = remainingSeconds(now, authFailures.globalLockedUntil);
    auto it = authFailures.byPeer.find(peer);
    if (it != authFailures.byPeer.end()) {
        std::erase_if(it->second.failures, [&](const auto& t) { return now - t >= kFailureWindow; });
        const int peerRetry = remainingSeconds(now, it->second.lockedUntil);
        if (peerRetry > retry) retry = peerRetry;
        const bool unlocked = now >= it->second.lockedUntil;
        const bool decayed = (it->second.lockouts == 0) || (now - it->second.lastSeen >= kLockoutDecayWindow);
        if (it->second.failures.empty() && unlocked && decayed) {
            authFailures.byPeer.erase(it);
        }
        return retry;
    }
    if (authFailures.byPeer.size() >= kMaxTrackedAuthPeers) {
        pruneExpiredPeersLocked(authFailures, now);
        if (authFailures.byPeer.size() >= kMaxTrackedAuthPeers) {
            bool hasUnlockedEntry = false;
            int minLockedRemaining = kMaxLockoutSeconds;
            for (const auto& [_, st] : authFailures.byPeer) {
                if (now >= st.lockedUntil) {
                    hasUnlockedEntry = true;
                    break;
                }
                const int rem = remainingSeconds(now, st.lockedUntil);
                if (rem > 0 && rem < minLockedRemaining) minLockedRemaining = rem;
            }
            if (!hasUnlockedEntry) {
                const int fullRetry = std::max(1, std::min(minLockedRemaining, kBaseLockoutSeconds));
                if (fullRetry > retry) retry = fullRetry;
            }
        }
    }
    return retry;
}

void directAuthRecordFailureLocked(AuthFailures& authFailures,
                                   const std::string& peer,
                                   Clock::time_point now) {
    std::erase_if(authFailures.globalFailures, [&](const auto& t) { return now - t >= kFailureWindow; });
    authFailures.globalFailures.push_back(now);
    if (authFailures.globalFailures.size() >= kGlobalFailureThreshold) {
        ++authFailures.globalLockouts;
        authFailures.globalFailures.clear();
        authFailures.globalLockedUntil = now + std::chrono::seconds(lockoutDurationSeconds(authFailures.globalLockouts));
    }

    auto it = authFailures.byPeer.find(peer);
    if (it == authFailures.byPeer.end() && authFailures.byPeer.size() >= kMaxTrackedAuthPeers) {
        pruneExpiredPeersLocked(authFailures, now);
        if (authFailures.byPeer.size() >= kMaxTrackedAuthPeers) {
            // Never evict an actively locked-out IP; only evict the oldest unlocked entry.
            auto evictIt = authFailures.byPeer.end();
            for (auto cur = authFailures.byPeer.begin(); cur != authFailures.byPeer.end(); ++cur) {
                if (now < cur->second.lockedUntil) continue;
                if (evictIt == authFailures.byPeer.end() || cur->second.lastSeen < evictIt->second.lastSeen) {
                    evictIt = cur;
                }
            }
            if (evictIt == authFailures.byPeer.end()) {
                return;
            }
            authFailures.byPeer.erase(evictIt);
        }
    }

    auto& st = authFailures.byPeer[peer];
    st.lastSeen = now;
    std::erase_if(st.failures, [&](const auto& t) { return now - t >= kFailureWindow; });
    st.failures.push_back(now);
    if (st.failures.size() >= kPerIpFailureThreshold) {
        ++st.lockouts;
        st.failures.clear();
        st.lockedUntil = now + std::chrono::seconds(lockoutDurationSeconds(st.lockouts));
    }
}

void registerTailnetAuth(http::Server& server, HostState& state) {
    server.set_pre_routing_handler([&state](const Req& r, Res& res) {
        bool hostLocal = state.local(r);
        auto host = r.get_header_value("Host");
        bool allowed = hostLocal;
        if (!allowed && !state.test && !r.has_header("Tailscale-Funnel-Request")) {
            const bool proxyOk = state.tailscaleProxyVerifier
                ? state.tailscaleProxyVerifier(r.remote_port, state.port)
                : isLoopbackPeerSystemTailscaled(r.remote_port, state.port);
            if (proxyOk) {
                std::lock_guard lock(state.mutex);
                if (host == state.net.authority && !host.empty()) {
                    auto ip = peerIP(r);
                    if (!ip.empty()) {
                        if (std::find(state.net.selfIps.begin(), state.net.selfIps.end(), ip) != state.net.selfIps.end()) {
                            allowed = true;
                        } else {
                            for (const auto& p : state.net.peers)
                                if (std::find(p.ips.begin(), p.ips.end(), ip) != p.ips.end()) {allowed = true; break;}
                        }
                    }
                }
            }
        }
        if (!allowed || r.has_header("Tailscale-Funnel-Request") || isCrossSiteApiRequest(r) ||
            (r.method != "GET" && r.method != "HEAD" && r.get_header_value("Origin") != (hostLocal ? "http://" : "https://") + host)) {
            replyError(res, "Private same-origin connection required", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (!checkBodyLimit(r, res)) {
            return http::Server::HandlerResponse::Handled;
        }
        return http::Server::HandlerResponse::Unhandled;
    });
}

void registerDirectAuth(http::Server& srv, HostState& state) {
    auto& mutex = state.mutex;
    auto& directCfg = state.directCfg;
    auto& authFailures = state.authFailures;
    srv.set_pre_routing_handler([&srv, &state, &mutex, &directCfg, &authFailures](const Req& r, Res& res) {
        DirectConfig cfgCopy;
        {
            std::lock_guard lock(mutex);
            cfgCopy = directCfg;
        }
        if (!cfgCopy.enabled || cfgCopy.token.empty()) {
            replyError(res, "Direct Network is disabled.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        auto host = r.get_header_value("Host");
        const uint16_t boundPort = srv.boundPort() ? srv.boundPort() : cfgCopy.port;
        if (r.has_header("Tailscale-Funnel-Request") || host.empty() ||
            !isAllowedDirectHostHeader(host, boundPort)) {
            replyError(res, "Direct connection required.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        if (isCrossSiteApiRequest(r)) {
            replyError(res, "Open this action from TailRemote.", 403);
            return http::Server::HandlerResponse::Handled;
        }
        const bool isHTTPS = false;
        const std::string origin = "http://" + host;
        const std::string peer = directPeerIP(r);

        if (r.method == "GET" && (r.path.starts_with("/T/") || r.path.starts_with("/t/"))) {
            const std::string pathToken = r.path.substr(3);
            if (!pathToken.empty() && pathToken.find('/') == std::string::npos) {
                int retryAfter = 0;
                std::string sessionToken;
                const auto outcome =
                    attemptDirectTokenAuth(state, peer, pathToken, retryAfter, sessionToken);
                if (outcome == DirectAuthResult::RateLimited) {
                    replyAuthError(res, "Too many failed attempts. Try again later.", 429, retryAfter);
                    return http::Server::HandlerResponse::Handled;
                }
                if (outcome == DirectAuthResult::Error) {
                    replyError(res, "Could not create session.", 500);
                    return http::Server::HandlerResponse::Handled;
                }
                res.status = 302;
                res.set_header("Location", "/");
                res.set_header("Cache-Control", "no-store");
                res.set_header("Referrer-Policy", "no-referrer");
                res.set_header("X-Frame-Options", "DENY");
                res.set_header("X-Content-Type-Options", "nosniff");
                if (outcome == DirectAuthResult::Ok) {
                    res.set_header("Set-Cookie", makeDirectCookie(sessionToken, isHTTPS));
                }
                res.set_content("", "text/plain");
                return http::Server::HandlerResponse::Handled;
            }
        }

        if (r.method == "GET" && !r.path.starts_with("/api/") && r.has_param("token")) {
            int retryAfter = 0;
            std::string sessionToken;
            const auto outcome = attemptDirectTokenAuth(state, peer, r.get_param_value("token"),
                                                        retryAfter, sessionToken);
            if (outcome == DirectAuthResult::RateLimited) {
                replyAuthError(res, "Too many failed attempts. Try again later.", 429, retryAfter);
                return http::Server::HandlerResponse::Handled;
            }
            if (outcome == DirectAuthResult::Error) {
                replyError(res, "Could not create session.", 500);
                return http::Server::HandlerResponse::Handled;
            }
            if (outcome == DirectAuthResult::Ok) {
                std::string safeLoc = "/";
                if (r.path != "/" && r.path != "/index.html" &&
                    r.path.size() > 1 && r.path.starts_with("/") && !r.path.starts_with("//") &&
                    r.path.find('\\') == std::string::npos) {
                    safeLoc = r.path;
                }
                res.status = 302;
                res.set_header("Location", safeLoc);
                res.set_header("Cache-Control", "no-store");
                res.set_header("Referrer-Policy", "no-referrer");
                res.set_header("Set-Cookie", makeDirectCookie(sessionToken, isHTTPS));
                res.set_header("X-Frame-Options", "DENY");
                res.set_header("X-Content-Type-Options", "nosniff");
                res.set_content("", "text/plain");
                return http::Server::HandlerResponse::Handled;
            }
        }

        if (r.path == "/api/auth" && r.method == "POST") {
            if (!originMatches(r.get_header_value("Origin"), origin)) {
                replyError(res, "Open this action from TailRemote.", 403);
                return http::Server::HandlerResponse::Handled;
            }
            if (!checkBodyLimit(r, res)) {
                return http::Server::HandlerResponse::Handled;
            }
            return http::Server::HandlerResponse::Unhandled;
        }

        if (r.path == "/api/direct" || r.path == "/api/settings" || r.path == "/api/peers") {
            replyError(res, "Local access required.", 403);
            return http::Server::HandlerResponse::Handled;
        }

        bool cookieAuth = false;
        std::string cookieVal;
        if (extractDirectCookie(r, cookieVal)) {
            const auto now = Clock::now();
            int retryAfter = 0;
            bool invalidCookie = false;
            {
                std::lock_guard lock(mutex);
                retryAfter = directAuthRateLimitRetryAfterLocked(authFailures, peer, now);
                if (retryAfter == 0) {
                    if (!directCfg.token.empty() &&
                        validateDirectSessionLocked(state.directSessions, cookieVal, now)) {
                        cookieAuth = true;
                    } else {
                        invalidCookie = true;
                        directAuthRecordFailureLocked(authFailures, peer, now);
                        retryAfter = directAuthRateLimitRetryAfterLocked(authFailures, peer, now);
                    }
                }
            }
            if (invalidCookie) {
                res.set_header("Set-Cookie", makeClearDirectCookie(isHTTPS));
            }
            if (retryAfter > 0) {
                replyAuthError(res, "Too many failed attempts. Try again later.", 429, retryAfter);
                return http::Server::HandlerResponse::Handled;
            }
        }

        if (r.path.starts_with("/api/")) {
            if (!cookieAuth) {
                replyAuthError(res, "Authentication required.", 401);
                return http::Server::HandlerResponse::Handled;
            }
            if (r.method != "GET" && r.method != "HEAD") {
                if (!originMatches(r.get_header_value("Origin"), origin)) {
                    replyError(res, "Open this action from TailRemote.", 403);
                    return http::Server::HandlerResponse::Handled;
                }
                if (!checkBodyLimit(r, res)) {
                    return http::Server::HandlerResponse::Handled;
                }
            }
        }
        return http::Server::HandlerResponse::Unhandled;
    });

    srv.Post("/api/auth", [&state, &mutex, &authFailures](const Req& r, Res& res) {
        const std::string peer = directPeerIP(r);
        auto bodyDoc = JsonDoc::parse(r.body);
        auto body = bodyDoc.root();
        const bool validBody = body.isObject() && body["token"].isString();
        if (!validBody) {
            int retryAfter = 0;
            {
                std::lock_guard lock(mutex);
                retryAfter = directAuthRateLimitRetryAfterLocked(authFailures, peer, Clock::now());
            }
            if (retryAfter > 0) {
                replyAuthError(res, "Too many failed attempts. Try again later.", 429, retryAfter);
                return;
            }
            replyAuthError(res, "Enter the passcode to connect.", 400);
            return;
        }
        int retryAfter = 0;
        std::string sessionToken;
        const auto outcome = attemptDirectTokenAuth(state, peer, trim(body.str("token")),
                                                    retryAfter, sessionToken);
        if (outcome == DirectAuthResult::RateLimited) {
            replyAuthError(res, "Too many failed attempts. Try again later.", 429, retryAfter);
            return;
        }
        if (outcome == DirectAuthResult::Error) {
            replyError(res, "Could not create session.", 500);
            return;
        }
        if (outcome == DirectAuthResult::Wrong) {
            replyAuthError(res, "Incorrect passcode.", 401);
            return;
        }
        res.set_header("Cache-Control", "no-store");
        res.set_header("Set-Cookie", makeDirectCookie(sessionToken, false));
        auto okDoc = MutJsonDoc::object();
        okDoc.root().set("ok", true);
        reply(res, okDoc, 200);
    });
}

void expireAuthFailures(HostState& state) {
    const auto now = Clock::now();
    std::lock_guard lock(state.mutex);
    std::erase_if(state.authFailures.globalFailures, [&](const auto& t) { return now - t >= kFailureWindow; });
    if (state.authFailures.globalFailures.empty() &&
        now >= state.authFailures.globalLockedUntil &&
        (state.authFailures.globalLockouts > 0 && now - state.authFailures.globalLockedUntil >= kLockoutDecayWindow)) {
        state.authFailures.globalLockouts = 0;
    }
    pruneExpiredPeersLocked(state.authFailures, now);
}
} // namespace tv::host_detail
