import Foundation

struct DirectAuthRateLimiter: Sendable {
    struct PeerRecord: Sendable {
        var recentFailures: [Date] = []
        var lockoutCount: Int = 0
        var lockedUntil: Date = .distantPast
        var lastFailureAt: Date = .distantPast
    }

    static let windowSeconds: TimeInterval = 60
    static let maxFailures = 5
    static let baseLockoutSeconds: TimeInterval = 60
    static let maxLockoutSeconds: TimeInterval = 3600
    static let maxTrackedPeers = 256
    static let globalMaxFailures = 20
    static let backoffResetIdleSeconds: TimeInterval = 3600

    private(set) var peers: [String: PeerRecord] = [:]
    private(set) var globalFailures: [Date] = []
    private(set) var globalLockoutCount: Int = 0
    private(set) var globalLockedUntil: Date = .distantPast
    private(set) var globalLastFailureAt: Date = .distantPast

    static func lockoutDuration(forLockoutCount count: Int) -> TimeInterval {
        guard count > 0 else { return 0 }
        let shift = min(count - 1, 10)
        return min(maxLockoutSeconds, baseLockoutSeconds * Double(1 << shift))
    }

    private mutating func pruneUnlockedForCapacity(now: Date) {
        for (ip, rec) in peers where rec.lockedUntil <= now {
            let idleAnchor = max(rec.lastFailureAt, rec.lockedUntil)
            if now.timeIntervalSince(idleAnchor) >= Self.backoffResetIdleSeconds {
                peers.removeValue(forKey: ip)
            }
        }
        guard peers.count >= Self.maxTrackedPeers else { return }
        if let oldestUnlocked = peers
            .filter({ $0.value.lockedUntil <= now })
            .min(by: { $0.value.lastFailureAt < $1.value.lastFailureAt })?.key {
            peers.removeValue(forKey: oldestUnlocked)
        }
    }

    mutating func retryAfter(for peerIP: String, now: Date = Date()) -> Int? {
        var remainingSeconds: TimeInterval = 0

        if globalLockedUntil > now {
            remainingSeconds = max(remainingSeconds, globalLockedUntil.timeIntervalSince(now))
        } else if globalLastFailureAt != .distantPast,
                  now.timeIntervalSince(max(globalLastFailureAt, globalLockedUntil)) >= Self.backoffResetIdleSeconds {
            globalFailures.removeAll()
            globalLockoutCount = 0
            globalLastFailureAt = .distantPast
            globalLockedUntil = .distantPast
        } else {
            globalFailures = globalFailures.filter { now.timeIntervalSince($0) < Self.windowSeconds }
        }

        if var rec = peers[peerIP] {
            if rec.lockedUntil > now {
                remainingSeconds = max(remainingSeconds, rec.lockedUntil.timeIntervalSince(now))
            } else if now.timeIntervalSince(max(rec.lastFailureAt, rec.lockedUntil)) >= Self.backoffResetIdleSeconds {
                peers.removeValue(forKey: peerIP)
            } else {
                rec.recentFailures = rec.recentFailures.filter { now.timeIntervalSince($0) < Self.windowSeconds }
                peers[peerIP] = rec
            }
        } else if peers.count >= Self.maxTrackedPeers {
            pruneUnlockedForCapacity(now: now)
            if peers.count >= Self.maxTrackedPeers {
                // All tracked slots hold active lockouts; never evict locked-out IPs.
                let minLockout = peers.values
                    .map { $0.lockedUntil.timeIntervalSince(now) }
                    .filter { $0 > 0 }
                    .min() ?? Self.baseLockoutSeconds
                remainingSeconds = max(remainingSeconds, minLockout)
            }
        }

        guard remainingSeconds > 0 else { return nil }
        return max(1, min(Int(Self.maxLockoutSeconds), Int(ceil(remainingSeconds))))
    }

    mutating func recordFailure(for peerIP: String, now: Date = Date()) {
        if globalLockedUntil <= now,
           globalLastFailureAt != .distantPast,
           now.timeIntervalSince(max(globalLastFailureAt, globalLockedUntil)) >= Self.backoffResetIdleSeconds {
            globalLockoutCount = 0
        }
        globalFailures = globalFailures.filter { now.timeIntervalSince($0) < Self.windowSeconds }
        globalFailures.append(now)
        globalLastFailureAt = now
        if globalFailures.count >= Self.globalMaxFailures {
            globalLockoutCount += 1
            let dur = Self.lockoutDuration(forLockoutCount: globalLockoutCount)
            globalLockedUntil = now.addingTimeInterval(dur)
            globalFailures.removeAll()
        }

        if peers[peerIP] == nil && peers.count >= Self.maxTrackedPeers {
            pruneUnlockedForCapacity(now: now)
            if peers.count >= Self.maxTrackedPeers {
                // Capacity is saturated with active locked-out peers; refuse eviction.
                return
            }
        }

        var rec = peers[peerIP] ?? PeerRecord()
        if rec.lockedUntil <= now,
           rec.lastFailureAt != .distantPast,
           now.timeIntervalSince(max(rec.lastFailureAt, rec.lockedUntil)) >= Self.backoffResetIdleSeconds {
            rec.lockoutCount = 0
        }
        rec.recentFailures = rec.recentFailures.filter { now.timeIntervalSince($0) < Self.windowSeconds }
        rec.recentFailures.append(now)
        rec.lastFailureAt = now
        if rec.recentFailures.count >= Self.maxFailures {
            rec.lockoutCount += 1
            let dur = Self.lockoutDuration(forLockoutCount: rec.lockoutCount)
            rec.lockedUntil = now.addingTimeInterval(dur)
            rec.recentFailures.removeAll()
        }
        peers[peerIP] = rec
    }

    mutating func clear(peerIP: String) {
        peers.removeValue(forKey: peerIP)
    }

    mutating func clearAll() {
        peers.removeAll()
        globalFailures.removeAll()
        globalLockoutCount = 0
        globalLockedUntil = .distantPast
        globalLastFailureAt = .distantPast
    }
}

extension HostHTTPServer {
    private static let directCookieName = "tr_direct"
    private static let maxDirectSessions = 256

    // MARK: - Direct Network (LAN / VPN) Handler

    private static func isNonDocumentSubresourceFetch(_ headers: [String: String]) -> Bool {
        guard let dest = headers["sec-fetch-dest"]?.trimmingCharacters(in: .whitespaces).lowercased(),
              !dest.isEmpty else {
            return false
        }
        return dest != "document"
    }

    private static func safeTokenRedirectLocation(for path: String) -> String {
        guard !path.isEmpty, path != "/", path != "/index.html" else { return "/" }
        guard path.hasPrefix("/display/"),
              !path.hasPrefix("//"),
              !path.contains("\r"),
              !path.contains("\n"),
              !path.contains("\\") else {
            return "/"
        }
        return path.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? "/"
    }

    private func makeTokenRedirectResponse(location: String, sessionToken: String?) -> HostResponse {
        var headers: [String: String] = [
            "location": location,
            "cache-control": "no-store",
            "referrer-policy": "no-referrer",
            "content-security-policy": Self.htmlContentSecurityPolicy,
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff"
        ]
        if let sessionToken {
            headers["set-cookie"] = makeDirectCookie(sessionToken: sessionToken)
        }
        return HostResponse(status: 302, headers: headers)
    }

    private func issueDirectSessionToken() -> String? {
        guard let sessionToken = DirectNetworkConfig.generateSessionToken() else {
            return nil
        }
        if directSessions.count >= Self.maxDirectSessions,
           let oldest = directSessions.min(by: { $0.value < $1.value })?.key {
            directSessions.removeValue(forKey: oldest)
        }
        directSessions[sessionToken] = Date()
        return sessionToken
    }

    private func isValidDirectSessionCookie(_ candidate: String) -> Bool {
        guard directConfig.enabled,
              !directConfig.token.isEmpty,
              LocalKeyStore.isValidKey(candidate) else {
            return false
        }
        var matchedKey: String?
        for key in directSessions.keys {
            if DirectNetworkConfig.constantTimeEqual(candidate, key) {
                matchedKey = key
            }
        }
        if let matchedKey {
            directSessions[matchedKey] = Date()
            return true
        }
        return false
    }

    func clearDirectSessions() {
        directSessions.removeAll()
    }

    func httpResponseDirect(to request: HTTPRequest) async -> HostResponse {
        guard directConfig.enabled, !directConfig.token.isEmpty else {
            return .error("Direct Network is disabled.", status: 403)
        }
        let headers = request.headers
        guard headers["tailscale-funnel-request"] == nil,
              let host = headers["host"], !host.isEmpty,
              DirectNetwork.isAllowedDirectHost(host, boundPort: directBoundPort) else {
            return .error("Direct connection required.", status: 403)
        }
        if request.path.hasPrefix("/api/"), isForbiddenCrossOriginFetch(headers) {
            return .error("Open this action from TailRemote.", status: 403)
        }

        // Direct Network listener is plain HTTP exposed directly on LAN/VPN; never trust
        // client-supplied X-Forwarded-Proto or X-Forwarded-For headers.
        let origin = "http://" + host
        let peerIP = DirectNetwork.normalizeMappedIPv4(request.clientIP).lowercased()
        let isSubresourceFetch = Self.isNonDocumentSubresourceFetch(headers)

        // Short QR/link bootstrap: GET /T/<token> or /t/<token> sets HttpOnly opaque cookie and redirects to /.
        if request.method == "GET",
           (request.path.hasPrefix("/T/") || request.path.hasPrefix("/t/")) {
            let pathToken = String(request.path.dropFirst(3))
            if !pathToken.isEmpty && !pathToken.contains("/") {
                if isSubresourceFetch {
                    return .error("Navigation required.", status: 403)
                }
                if let retryAfter = rateLimitRetryAfter(peerIP) {
                    return rateLimitedResponse(retryAfter: retryAfter)
                }
                let matchedToken = directConfig.token
                if DirectNetworkConfig.tokenMatches(pathToken, expected: matchedToken) {
                    guard let sessionToken = issueDirectSessionToken() else {
                        return .error("Authentication unavailable.", status: 500)
                    }
                    clearAuthFailures(peerIP)
                    return makeTokenRedirectResponse(location: "/", sessionToken: sessionToken)
                }
                recordAuthFailure(peerIP)
                return makeTokenRedirectResponse(location: "/", sessionToken: nil)
            }
        }

        // One-click QR / link bootstrap: GET /?token=<secret> sets HttpOnly opaque cookie and 302 redirects to /.
        if request.method == "GET" && !request.path.hasPrefix("/api/"),
           let queryToken = request.query["token"], !queryToken.isEmpty {
            if !isSubresourceFetch {
                if let retryAfter = rateLimitRetryAfter(peerIP) {
                    return rateLimitedResponse(retryAfter: retryAfter)
                }
                let matchedToken = directConfig.token
                if DirectNetworkConfig.tokenMatches(queryToken, expected: matchedToken) {
                    guard let sessionToken = issueDirectSessionToken() else {
                        return .error("Authentication unavailable.", status: 500)
                    }
                    clearAuthFailures(peerIP)
                    let target = Self.safeTokenRedirectLocation(for: request.path)
                    return makeTokenRedirectResponse(location: target, sessionToken: sessionToken)
                }
                recordAuthFailure(peerIP)
            }
        }

        // Handle POST /api/auth before checking cookie.
        if request.path == "/api/auth" && request.method == "POST" {
            guard originMatches(headers["origin"], expected: origin) else {
                return .error("Open this action from TailRemote.", status: 403)
            }
            return await handleDirectAuth(request, peerIP: peerIP)
        }

        var authenticated = false
        var clearStaleCookie = false
        if let cookieValue = extractDirectCookie(request) {
            if let retryAfter = rateLimitRetryAfter(peerIP) {
                return rateLimitedResponse(retryAfter: retryAfter)
            }
            if isValidDirectSessionCookie(cookieValue) {
                authenticated = true
            } else {
                recordAuthFailure(peerIP)
                if let retryAfter = rateLimitRetryAfter(peerIP) {
                    return rateLimitedResponse(retryAfter: retryAfter, clearCookie: true)
                }
                clearStaleCookie = true
            }
        }
        if request.path.hasPrefix("/api/"), !authenticated {
            var extra: [String: String] = [:]
            if clearStaleCookie { extra["Set-Cookie"] = makeClearDirectCookie() }
            return .error("Authentication required.", status: 401, authRequired: true, extraHeaders: extra)
        }
        if request.path == "/api/peers" {
            return .error("Tailnet access required.", status: 403)
        }

        let resp = await response(to: request, local: false, direct: true, origin: origin, clientIP: peerIP, hostHeader: host, inlineStatus: authenticated)
        if clearStaleCookie {
            var respHeaders = resp.headers
            respHeaders["set-cookie"] = makeClearDirectCookie()
            return HostResponse(status: resp.status, headers: respHeaders, body: resp.body, file: resp.file)
        }
        return resp
    }

    private func rateLimitRetryAfter(_ peerIP: String) -> Int? {
        authRateLimiter.retryAfter(for: peerIP)
    }

    private func rateLimitedResponse(retryAfter: Int, clearCookie: Bool = false) -> HostResponse {
        var extra = ["Retry-After": String(retryAfter)]
        if clearCookie { extra["Set-Cookie"] = makeClearDirectCookie() }
        return .error(
            "Too many failed attempts. Try again later.",
            status: 429,
            authRequired: true,
            extraHeaders: extra
        )
    }

    private func recordAuthFailure(_ peerIP: String) {
        authRateLimiter.recordFailure(for: peerIP)
    }

    private func clearAuthFailures(_ peerIP: String) {
        authRateLimiter.clear(peerIP: peerIP)
    }

    func clearAllAuthFailures() {
        authRateLimiter.clearAll()
    }

    private func handleDirectAuth(_ request: HTTPRequest, peerIP: String) async -> HostResponse {
        if let retryAfter = rateLimitRetryAfter(peerIP) {
            return rateLimitedResponse(retryAfter: retryAfter)
        }
        let body: Data
        do {
            body = try await request.readBodyData(
                maxBytes: 4096,
                deadlineSeconds: TailHTTPServer.defaultHeaderTimeout
            )
        } catch HTTPBodyError.payloadTooLarge {
            return .error("Request body too large.", status: 413, authRequired: true)
        } catch {
            return .error("Enter the passcode to connect.", status: 400, authRequired: true)
        }
        return completeDirectAuth(body: body, peerIP: peerIP)
    }

    private func completeDirectAuth(body: Data, peerIP: String) -> HostResponse {
        guard directConfig.enabled else {
            return .error("Direct access has expired.", status: 401, authRequired: true)
        }
        guard let dict = try? JSONObject.decode(body), let token = dict["token"] as? String else {
            return .error("Enter the passcode to connect.", status: 400, authRequired: true)
        }
        if let retryAfter = rateLimitRetryAfter(peerIP) {
            return rateLimitedResponse(retryAfter: retryAfter)
        }
        let candidate = token.trimmingCharacters(in: .whitespacesAndNewlines)
        guard DirectNetworkConfig.tokenMatches(candidate, expected: directConfig.token) else {
            recordAuthFailure(peerIP)
            return .error("Incorrect passcode.", status: 401, authRequired: true)
        }
        guard let sessionToken = issueDirectSessionToken() else {
            return .error("Authentication unavailable.", status: 500)
        }
        clearAuthFailures(peerIP)
        do {
            return try .json(["ok": true], status: 200, extraHeaders: [
                "Set-Cookie": makeDirectCookie(sessionToken: sessionToken)
            ])
        } catch {
            return .error(error.localizedDescription, status: 500)
        }
    }

    private func extractDirectCookie(_ request: HTTPRequest) -> String? {
        guard let cookieHeader = request.headers["cookie"] else { return nil }
        for part in cookieHeader.split(separator: ";") {
            let trimmed = part.trimmingCharacters(in: .whitespaces)
            guard let eq = trimmed.firstIndex(of: "=") else { continue }
            if trimmed[..<eq] == Self.directCookieName {
                return String(trimmed[trimmed.index(after: eq)...])
            }
        }
        return nil
    }

    private func makeDirectCookie(sessionToken: String) -> String {
        "\(Self.directCookieName)=\(sessionToken); HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000"
    }

    private func makeClearDirectCookie() -> String {
        "\(Self.directCookieName)=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"
    }
}
