import CoreGraphics
import Darwin
import Foundation
import ImageIO

struct HostRequest: Sendable {
    let method: String
    let path: String
    let body: Data
    let local: Bool
    let direct: Bool
    let directToken: String?
    let clientIP: String?
    let hostHeader: String?
    let query: [String: String]

    init(
        method: String,
        path: String,
        body: Data,
        local: Bool,
        direct: Bool,
        directToken: String?,
        clientIP: String?,
        hostHeader: String?,
        query: [String: String] = [:]
    ) {
        self.method = method
        self.path = path
        self.body = body
        self.local = local
        self.direct = direct
        self.directToken = directToken
        self.clientIP = clientIP
        self.hostHeader = hostHeader
        self.query = query
    }
}

struct HostResponse: Sendable {
    let status: Int
    let headers: [String: String]
    var body = Data()
    var file: HTTPFileBody?

    init(status: Int, headers: [String: String], body: Data = Data(), file: HTTPFileBody? = nil) {
        self.status = status
        self.headers = headers
        self.body = body
        self.file = file
    }

    @inline(never)
    init(status: Int, type: String, body: Data, extraHeaders: [String: String] = [:]) {
        var headers: [String: String] = [
            "content-type": type,
            "cache-control": "no-store",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff"
        ]
        for (key, value) in extraHeaders {
            headers[key.lowercased()] = value
        }
        self.status = status
        self.headers = headers
        self.body = body
    }

    @inline(never)
    static func json(_ value: Any, status: Int = 200, extraHeaders: [String: String] = [:]) throws -> Self {
        Self(status: status, type: "application/json", body: try JSONSerialization.data(withJSONObject: value), extraHeaders: extraHeaders)
    }

    @inline(never)
    static func error(_ message: String, status: Int, code: String? = nil, authRequired: Bool = false, extraHeaders: [String: String] = [:]) -> Self {
        var fields: [String: Any] = ["error": message]
        if let code { fields["code"] = code }
        if authRequired { fields["authRequired"] = true }
        return Self(status: status, type: "application/json", body: (try? JSONSerialization.data(withJSONObject: fields)) ?? Data(), extraHeaders: extraHeaders)
    }
}

actor HostHTTPServer {
    typealias Handler = @Sendable (HostRequest) async throws -> HostResponse
    typealias UploadCreator = @Sendable (String, String, String?, String?, Bool, String?) async throws -> (url: URL, handle: FileHandle?, relativePath: String, releaseLease: (@Sendable () -> Void)?)
    typealias DownloadLookup = @Sendable (String) async -> (url: URL, name: String)?
    typealias TailscaleProxyVerifier = @Sendable (_ clientIP: String, _ clientPort: UInt16, _ serverPort: UInt16) -> Bool
    typealias TailnetPeerRefresher = @Sendable () async -> Set<String>?

    static let htmlContentSecurityPolicy =
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

    private let listener: TailHTTPServer
    private let pacer: HTTPTransferPacer
    private var directListener: TailHTTPServer?
    private var directTask: Task<Void, Never>?
    private let directAdvertiser = DirectNetworkAdvertiser()
    var directConfig = DirectNetworkConfig()
    var directBoundPort: UInt16 = 0
    private var directGeneration: UInt64 = 0
    var authRateLimiter = DirectAuthRateLimiter()
    var directSessions: [String: Date] = [:]

    private let webRoot: URL
    private let handler: Handler
    private let createUpload: UploadCreator
    private let downloadLookup: DownloadLookup
    private let appleTouchIconProvider: (@Sendable () -> Data?)?
    private let tailscaleProxyVerifier: TailscaleProxyVerifier
    private let tailnetPeerRefresher: TailnetPeerRefresher?
    nonisolated let localKey: String
    private let localKeyURL: URL?
    private var persistedLocalKey = false
    private var stopped = false
    private var remoteOrigin: String?
    private var remoteAvailable = false
    private var allowedTailnetIPs: Set<String> = []
    private var remoteGeneration: UInt64 = 0
    private var lastTailnetPeerRefresh: Date = .distantPast

    /// Thread-safe lazily-cached 180×180 PNG rendered once from `TailRemote.icns` in the app bundle.
    static let cachedAppleTouchIconPNG: Data? = {
        guard let url = Bundle.main.url(forResource: "TailRemote", withExtension: "icns") else {
            return nil
        }
        return renderAppleTouchIconPNG(from: url)
    }()

    static func renderAppleTouchIconPNG(from icnsURL: URL, size: Int = 180) -> Data? {
        guard let source = CGImageSourceCreateWithURL(icnsURL as CFURL, nil),
              let cgImage = CGImageSourceCreateImageAtIndex(source, 0, nil) else {
            return nil
        }
        let colorSpace = CGColorSpace(name: CGColorSpace.sRGB) ?? CGColorSpaceCreateDeviceRGB()
        guard let ctx = CGContext(
            data: nil,
            width: size,
            height: size,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: colorSpace,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            return nil
        }
        ctx.interpolationQuality = .high
        ctx.draw(cgImage, in: CGRect(x: 0, y: 0, width: size, height: size))
        guard let scaled = ctx.makeImage(),
              let data = CFDataCreateMutable(nil, 0),
              let dest = CGImageDestinationCreateWithData(data, "public.png" as CFString, 1, nil) else {
            return nil
        }
        CGImageDestinationAddImage(dest, scaled, nil)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return data as Data
    }

    init(
        webRoot: URL,
        port: UInt16 = TSAccess.localPort,
        handler: @escaping Handler,
        createUpload: @escaping UploadCreator,
        downloadLookup: @escaping DownloadLookup,
        appleTouchIconProvider: (@Sendable () -> Data?)? = nil,
        pacer: HTTPTransferPacer = .shared,
        tailscaleProxyVerifier: @escaping TailscaleProxyVerifier = {
            TailscaleProxyPeer.isTrustedLoopbackProxy(clientIP: $0, clientPort: $1, serverPort: $2)
        },
        localKey: String = LocalKeyStore.generateKey(),
        localKeyURL: URL? = nil,
        tailnetPeerRefresher: TailnetPeerRefresher? = nil
    ) {
        self.pacer = pacer
        // Loopback listener receives both local panel traffic and all Tailscale Serve proxied peers over 127.0.0.1.
        self.listener = TailHTTPServer(
            host: "127.0.0.1",
            port: port,
            maxConnections: TailHTTPServer.defaultMaxConnections,
            maxConnectionsPerIP: TailHTTPServer.defaultMaxConnections,
            pacer: pacer
        )
        self.webRoot = webRoot
        self.handler = handler
        self.createUpload = createUpload
        self.downloadLookup = downloadLookup
        self.appleTouchIconProvider = appleTouchIconProvider
        self.tailscaleProxyVerifier = tailscaleProxyVerifier
        self.tailnetPeerRefresher = tailnetPeerRefresher
        self.localKey = localKey
        self.localKeyURL = localKeyURL
    }

    func setRemoteURL(_ url: URL?, allowedIPs: Set<String> = []) {
        remoteGeneration &+= 1
        remoteOrigin = url?.absoluteString
        remoteAvailable = url != nil
        if url == nil {
            allowedTailnetIPs = []
        } else {
            allowedTailnetIPs = Set(
                allowedIPs
                    .map { DirectNetwork.normalizeMappedIPv4($0).lowercased() }
                    .filter { !$0.isEmpty }
            )
        }
        syncAdvertiser()
    }

    func markRemoteUnavailable() {
        remoteAvailable = false
        syncAdvertiser()
    }

    private func syncAdvertiser() {
        guard directConfig.enabled, directBoundPort > 0 else {
            directAdvertiser.stop()
            return
        }
        directAdvertiser.sync(
            remoteURL: nil,
            directPort: directBoundPort
        )
    }
    func waitUntilListening() async throws { try await listener.waitUntilListening() }

    var listeningPort: UInt16? {
        get async {
            await listener.listeningPort
        }
    }

    func stop() async {
        stopped = true
        directGeneration &+= 1
        remoteGeneration &+= 1
        directConfig.enabled = false
        clearDirectSessions()
        clearAllAuthFailures()
        remoteOrigin = nil
        remoteAvailable = false
        allowedTailnetIPs.removeAll()
        await stopDirect()
        await listener.stop()
        if persistedLocalKey, let localKeyURL {
            LocalKeyStore.remove(at: localKeyURL, matching: localKey)
            persistedLocalKey = false
        }
    }

    func run() async throws {
        defer {
            if persistedLocalKey, let localKeyURL {
                LocalKeyStore.remove(at: localKeyURL, matching: localKey)
                persistedLocalKey = false
            }
        }
        try await listener.run(onListening: { try await self.persistLocalKey() }) {
            request in await self.httpResponse(to: request)
        }
    }

    private func persistLocalKey() throws {
        guard !stopped else { throw CancellationError() }
        if let localKeyURL {
            try LocalKeyStore.write(localKey, to: localKeyURL)
            persistedLocalKey = true
        }
    }

    func configureDirect(_ config: DirectNetworkConfig) async throws {
        directGeneration &+= 1
        let gen = directGeneration

        if !config.enabled {
            directConfig = config
            clearDirectSessions()
            clearAllAuthFailures()
            await stopDirect()
            return
        }

        let listenerAlive: Bool
        if let directListener {
            listenerAlive = await directListener.listeningPort != nil
        } else {
            listenerAlive = false
        }
        guard gen == directGeneration else { return }

        let needsRestart = !listenerAlive || directConfig.port != config.port
        guard needsRestart else {
            let tokenChanged = config.token != directConfig.token
            directConfig = config
            if tokenChanged { clearDirectSessions() }
            clearAllAuthFailures()
            directBoundPort = await directListener?.listeningPort ?? config.port
            guard gen == directGeneration else { return }
            syncAdvertiser()
            return
        }

        // Start the new listener before stopping the existing one.
        let newServer = TailHTTPServer(host: "0.0.0.0", port: config.port, reuse: true, pacer: pacer)
        let newTask = Task {
            do { try await newServer.run { request in await self.httpResponseDirect(to: request) } }
            catch is CancellationError { }
            catch {
                NSLog("TailRemote Direct HTTP: %@", error.localizedDescription)
            }
        }
        do {
            try await newServer.waitUntilListening()
        } catch {
            await newServer.stop()
            newTask.cancel()
            throw error
        }

        let boundPort = await newServer.listeningPort ?? config.port
        guard gen == directGeneration else {
            await newServer.stop()
            newTask.cancel()
            return
        }

        let tokenChanged = config.token != directConfig.token
        let oldServer = directListener
        let oldTask = directTask
        directListener = newServer
        directTask = newTask
        directConfig = config
        directBoundPort = boundPort
        if tokenChanged { clearDirectSessions() }
        clearAllAuthFailures()
        syncAdvertiser()

        if let oldServer {
            await oldServer.stop()
        }
        oldTask?.cancel()
    }

    private func stopDirect() async {
        directBoundPort = 0
        syncAdvertiser()
        let server = directListener
        let task = directTask
        directListener = nil
        directTask = nil
        if let server {
            await server.stop()
        }
        task?.cancel()
    }

    // MARK: - Loopback & Tailscale Serve Handler

    private func isAllowedTailnetIP(_ ip: String) async -> Bool {
        if allowedTailnetIPs.contains(ip) {
            return true
        }
        guard let refresher = tailnetPeerRefresher,
              TSAccess.isTailscaleIP(ip) else {
            return false
        }
        let now = Date()
        guard now.timeIntervalSince(lastTailnetPeerRefresh) >= 5 else {
            return false
        }
        lastTailnetPeerRefresh = now
        let gen = remoteGeneration
        if let refreshed = await refresher(), gen == remoteGeneration {
            let normalized = Set(
                refreshed
                    .map { DirectNetwork.normalizeMappedIPv4($0).lowercased() }
                    .filter { !$0.isEmpty }
            )
            if !normalized.isEmpty {
                allowedTailnetIPs = normalized
            }
        }
        return allowedTailnetIPs.contains(ip)
    }

    private func httpResponse(to request: HTTPRequest) async -> HostResponse {
        let headers = request.headers
        // Serve passes the original authority. Never accept a public Funnel request.
        guard headers["tailscale-funnel-request"] == nil,
              let host = headers["host"] else {
            return .error("Private connection required.", status: 403)
        }
        let boundPort = await listeningPort
        let localAuthority = boundPort.map { "127.0.0.1:\($0)" }
        let localSecretOk = !localKey.isEmpty
            && headers["x-tailremote-local"].map { DirectNetworkConfig.constantTimeEqual($0, localKey) } == true
        let local = host == localAuthority && headers["x-forwarded-for"] == nil && localSecretOk
        let origin = (local ? "http://" : "https://") + host
        let rawClientIP = headers["x-forwarded-for"]?.split(separator: ",").last?
            .trimmingCharacters(in: .whitespaces)
        let normalizedClientIP = rawClientIP.map { DirectNetwork.normalizeMappedIPv4($0).lowercased() }
        var isVerifiedRemote = !local
            && origin == remoteOrigin
            && normalizedClientIP.map({ !$0.isEmpty }) == true
            && boundPort.map { tailscaleProxyVerifier(request.clientIP, request.clientPort, $0) } == true
        if isVerifiedRemote, let ip = normalizedClientIP {
            isVerifiedRemote = await isAllowedTailnetIP(ip)
        }
        guard local || isVerifiedRemote else {
            return .error("Unknown host.", status: 403)
        }
        if !local && !remoteAvailable {
            if request.path.hasPrefix("/api/"),
               isForbiddenCrossOriginFetch(headers)
                || (request.method != "GET" && !originMatches(headers["origin"], expected: origin)) {
                return .error("Open this action from TailRemote.", status: 403)
            }
            return .error(
                TSAccess.AccessError.reconnecting.errorDescription ?? "Tailscale is reconnecting...",
                status: 503,
                extraHeaders: ["Retry-After": "5"]
            )
        }

        return await response(
            to: request,
            local: local,
            direct: false,
            origin: origin,
            clientIP: local ? nil : normalizedClientIP,
            hostHeader: host
        )
    }

    func originMatches(_ actual: String?, expected: String) -> Bool {
        guard let actual else { return false }
        return actual.lowercased() == expected.lowercased()
    }

    func isForbiddenCrossOriginFetch(_ headers: [String: String]) -> Bool {
        guard let site = headers["sec-fetch-site"]?.trimmingCharacters(in: .whitespaces).lowercased(),
              !site.isEmpty else {
            return false
        }
        return site == "cross-site" || site == "cross-origin"
    }

    // MARK: - Shared File & API Handlers

    private nonisolated func handleFileUpload(_ request: HTTPRequest) async -> HostResponse {
        let filename = request.headers["x-filename"] ?? "file"
        let relativePath = request.headers["x-relative-path"]
        let transferId = request.headers["x-transfer-id"]
        let isDirectory = (request.headers["x-entry-type"] ?? "").lowercased() == "directory"
        let destination = (request.headers["x-destination"] ?? "downloads").lowercased()
        let destinationPath = request.headers["x-destination-path"]
        do {
            let (targetURL, handle, storedPath, releaseLease) = try await createUpload(filename, destination, relativePath, transferId, isDirectory, destinationPath)
            defer { releaseLease?() }
            var bytesWritten: Int64 = 0
            if isDirectory || handle == nil {
                while (try await request.nextBodyChunk()) != nil {}
                return try .json([
                    "name": targetURL.lastPathComponent,
                    "path": storedPath,
                    "destination": destination,
                    "size": 0
                ])
            }
            let fileHandle = handle!
            let writeThreshold = 65536
            var pending = Data()
            do {
                while let chunk = try await request.nextBodyChunk() {
                    try await pacer.pace(bytes: chunk.count)
                    let batch: Data
                    if pending.isEmpty && chunk.count >= writeThreshold {
                        batch = chunk
                    } else {
                        pending.append(chunk)
                        guard pending.count >= writeThreshold else { continue }
                        batch = pending
                        pending = Data()
                    }
                    try await HTTPFileIO.run { try fileHandle.write(contentsOf: batch) }
                    bytesWritten += Int64(batch.count)
                }
                let tail = pending
                try await HTTPFileIO.run {
                    if !tail.isEmpty { try fileHandle.write(contentsOf: tail) }
                    try fileHandle.close()
                }
                bytesWritten += Int64(tail.count)
            } catch {
                try? await HTTPFileIO.run {
                    try? fileHandle.close()
                    try FileManager.default.removeItem(at: targetURL)
                }
                throw error
            }
            return try .json([
                "name": targetURL.lastPathComponent,
                "path": storedPath,
                "destination": destination,
                "size": bytesWritten
            ])
        } catch let error as TailHTTPConnection.FramingError {
            return .error("Invalid HTTP request body.", status: error.status)
        } catch let error as PlatformError {
            return .error(error.localizedDescription, status: error.status)
        } catch {
            return .error(error.localizedDescription, status: 500)
        }
    }

    private nonisolated func handleFileDownload(_ request: HTTPRequest) async -> HostResponse {
        guard let token = request.query["token"], !token.isEmpty,
              let entry = await downloadLookup(token),
              let body = try? await HTTPFileIO.run({ try HTTPFileBody(url: entry.url) }) else {
            return .error("File is no longer available.", status: 404)
        }
        let encoded = entry.name.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? "download"
        var asciiFallback = ""
        asciiFallback.reserveCapacity(entry.name.count)
        for ch in entry.name {
            asciiFallback.append(ch.isASCII && ch != "\"" ? ch : "_")
        }
        return HostResponse(
            status: 200,
            headers: [
                "content-type": "application/octet-stream",
                "cache-control": "no-store",
                "x-frame-options": "DENY",
                "x-content-type-options": "nosniff",
                "content-disposition": "attachment; filename=\"\(asciiFallback)\"; filename*=UTF-8''\(encoded)"
            ],
            file: body
        )
    }

    private static func staticResource(for path: String) -> (file: String, mime: String)? {
        if path == "/" || path.hasPrefix("/display/") {
            return ("index.html", "text/html; charset=utf-8")
        }
        if path.hasPrefix("/i18n/") {
            let name = String(path.dropFirst("/i18n/".count))
            guard name.hasSuffix(".json") else { return nil }
            let stem = String(name.dropLast(".json".count))
            guard !stem.isEmpty, stem.count <= 32,
                  stem.unicodeScalars.allSatisfy({
                      ($0.value >= 0x41 && $0.value <= 0x5A) ||
                      ($0.value >= 0x61 && $0.value <= 0x7A) ||
                      ($0.value >= 0x30 && $0.value <= 0x39) ||
                      $0.value == 0x2D
                  }) else {
                return nil
            }
            return ("i18n/\(stem).json", "application/json; charset=utf-8")
        }
        // The bundle ships flat, read-only web assets.
        let file = String(path.dropFirst())
        guard !file.isEmpty, !file.contains("/"), !file.contains("\\"), file != ".", file != ".." else { return nil }
        switch (file as NSString).pathExtension {
        case "js": return (file, "text/javascript")
        case "css": return (file, "text/css")
        case "svg": return (file, "image/svg+xml")
        case "webmanifest": return (file, "application/manifest+json")
        case "png": return (file, "image/png")
        case "webp": return (file, "image/webp")
        default: return nil
        }
    }

    static func inlineStatusHTML(_ body: Data, statusJSON: Data) -> Data? {
        guard let html = String(data: body, encoding: .utf8),
              let range = html.range(of: "</head>", options: .caseInsensitive),
              let json = String(data: statusJSON, encoding: .utf8) else { return nil }
        var script = "<script type=\"application/json\" id=\"tr-initial-status\">"
        script.reserveCapacity(json.count + 64)
        for scalar in json.unicodeScalars {
            switch scalar.value {
            case 0x3C: script += "\\u003c"
            case 0x3E: script += "\\u003e"
            case 0x26: script += "\\u0026"
            case 0x2028: script += "\\u2028"
            case 0x2029: script += "\\u2029"
            default: script.unicodeScalars.append(scalar)
            }
        }
        script += "</script>"
        var inlined = html
        inlined.insert(contentsOf: script, at: range.lowerBound)
        return inlined.data(using: .utf8)!
    }

    func response(to request: HTTPRequest, local: Bool, direct: Bool, origin: String, clientIP: String?, hostHeader: String?, inlineStatus: Bool = true) async -> HostResponse {
        if request.path.hasPrefix("/api/"), isForbiddenCrossOriginFetch(request.headers) {
            return .error("Open this action from TailRemote.", status: 403)
        }
        if request.path == "/api/files/upload" && request.method == "POST" {
            guard originMatches(request.headers["origin"], expected: origin) else {
                return .error("Open this action from TailRemote.", status: 403)
            }
            return await handleFileUpload(request)
        }
        if request.path == "/api/files/download" && request.method == "GET" {
            return await handleFileDownload(request)
        }
        if request.path.hasPrefix("/api/") {
            if request.method != "GET" && !originMatches(request.headers["origin"], expected: origin) {
                return .error("Open this action from TailRemote.", status: 403)
            }
            // JSON can encode each clipboard byte as a six-byte Unicode escape.
            let maxBytes = request.path == "/api/clipboard" ? (12 * 1024 * 1024 + 4096) : (512 * 1024)
            let token = direct ? directConfig.token : nil
            do {
                let input = HostRequest(
                    method: request.method,
                    path: request.path,
                    body: try await request.readBodyData(maxBytes: maxBytes),
                    local: local,
                    direct: direct,
                    directToken: token,
                    clientIP: clientIP,
                    hostHeader: hostHeader,
                    query: request.query
                )
                return try await handler(input)
            } catch HTTPBodyError.payloadTooLarge {
                return .error("Request body too large.", status: 413)
            } catch {
                return .error(error.localizedDescription, status: 400)
            }
        }

        guard request.method == "GET" || request.method == "HEAD" else {
            return .error("Method not supported.", status: 405)
        }
        guard let resource = Self.staticResource(for: request.path) else {
            return .error("Not found.", status: 404)
        }
        let url = webRoot.appendingPathComponent(resource.file)
        let isHTML = resource.mime.hasPrefix("text/html")
        let htmlHeaders: [String: String] = isHTML ? [
            "Content-Security-Policy": Self.htmlContentSecurityPolicy,
            "Referrer-Policy": "no-referrer"
        ] : [:]
        if let body = try? await HTTPFileIO.run({ try Data(contentsOf: url) }) {
            if resource.file == "index.html", request.method == "GET", inlineStatus,
               let statusResp = try? await handler(HostRequest(
                   method: "GET",
                   path: "/api/status",
                   body: Data(),
                   local: local,
                   direct: direct,
                   directToken: direct ? directConfig.token : nil,
                   clientIP: clientIP,
                   hostHeader: hostHeader
               )),
               statusResp.status == 200,
               let inlined = Self.inlineStatusHTML(body, statusJSON: statusResp.body) {
                var extra = htmlHeaders
                extra["Cache-Control"] = "no-store"
                return HostResponse(status: 200, type: resource.mime, body: inlined, extraHeaders: extra)
            }
            return HostResponse(status: 200, type: resource.mime, body: body, extraHeaders: htmlHeaders)
        }
        if resource.file == "icon-180.png", let png = appleTouchIconProvider?() ?? Self.cachedAppleTouchIconPNG {
            return HostResponse(status: 200, type: "image/png", body: png, extraHeaders: [
                "Cache-Control": "public, max-age=86400"
            ])
        }
        return .error("Web resource not found.", status: 404)
    }
}
