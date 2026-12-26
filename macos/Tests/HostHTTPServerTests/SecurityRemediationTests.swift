import AppKit
import Foundation
import XCTest
@testable import TailRemote

final class SecurityRemediationTests: XCTestCase {
    func testDirectAuthRateLimiterExponentialBackoffGlobalLimitAndCapacityProtection() {
        var limiter = DirectAuthRateLimiter()
        var now = Date(timeIntervalSince1970: 1_700_000_000)

        // 1. Exponential backoff for a single peer: 60s -> 120s -> 240s -> 480s -> 960s -> 1920s -> 3600s -> 3600s.
        let expectedLockouts = [60, 120, 240, 480, 960, 1920, 3600, 3600]
        for (cycle, expectedSeconds) in expectedLockouts.enumerated() {
            for attempt in 0..<DirectAuthRateLimiter.maxFailures {
                XCTAssertNil(limiter.retryAfter(for: "192.168.1.10", now: now), "cycle \(cycle) attempt \(attempt)")
                limiter.recordFailure(for: "192.168.1.10", now: now)
            }
            let retryAfter = limiter.retryAfter(for: "192.168.1.10", now: now)
            XCTAssertEqual(retryAfter, expectedSeconds, "cycle \(cycle) expected \(expectedSeconds)s lockout")
            // Advance just past lockout expiry (within backoffResetIdleSeconds so consecutive escalation continues).
            now = now.addingTimeInterval(Double(expectedSeconds) + 1)
        }

        // 2. Global rate limit triggers across distinct IPs after 20 failures within 60s.
        limiter.clearAll()
        let base = Date(timeIntervalSince1970: 1_700_100_000)
        for i in 0..<4 {
            let ip = "10.0.0.\(i + 1)"
            for _ in 0..<DirectAuthRateLimiter.maxFailures {
                limiter.recordFailure(for: ip, now: base)
            }
        }
        // A brand-new 5th IP is globally rate-limited.
        XCTAssertEqual(limiter.retryAfter(for: "10.0.0.99", now: base), 60)

        // 3. Capacity saturation at 256 actively locked-out IPs MUST NEVER evict active lockouts and returns 429 for #257.
        limiter.clearAll()
        let satNow = Date(timeIntervalSince1970: 1_700_200_000)
        for i in 0..<DirectAuthRateLimiter.maxTrackedPeers {
            let ip = "10.1.\(i / 256).\(i % 256)"
            for _ in 0..<DirectAuthRateLimiter.maxFailures {
                limiter.recordFailure(for: ip, now: satNow)
            }
        }
        XCTAssertEqual(limiter.peers.count, DirectAuthRateLimiter.maxTrackedPeers)
        let overflowRetry = limiter.retryAfter(for: "10.2.0.1", now: satNow)
        XCTAssertNotNil(overflowRetry)
        limiter.recordFailure(for: "10.2.0.1", now: satNow)
        XCTAssertEqual(limiter.peers.count, DirectAuthRateLimiter.maxTrackedPeers)
        XCTAssertNotNil(limiter.peers["10.1.0.0"], "Active locked-out IP must never be evicted")
        XCTAssertNil(limiter.peers["10.2.0.1"], "Overflow peer must not displace active locked-out IPs")
        XCTAssertNotNil(limiter.retryAfter(for: "10.1.0.0", now: satNow))
    }

    func testDirectHostHeaderValidationBlocksDNSRebindingAndWrongPorts() {
        let localIPs: Set<String> = ["192.168.1.42", "169.254.10.20"]

        // Allowed hosts with exact bound port
        for host in [
            "127.0.0.1:7444",
            "[::1]:7444",
            "[::ffff:127.0.0.1]:7444",
            "localhost:7444",
            "LOCALHOST:7444",
            "studio-mac.local:7444",
            "studio-mac.local.:7444",
            "192.168.1.42:7444",
            "[::ffff:192.168.1.42]:7444",
            "169.254.10.20:7444"
        ] {
            XCTAssertTrue(
                DirectNetwork.isAllowedDirectHost(host, boundPort: 7444, localIPv4s: localIPs),
                "Expected allowed Direct Host: \(host)"
            )
        }

        // Rejected hosts: external domains, wrong ports, missing ports, foreign IPs, malformed authorities
        for host in [
            "",
            "evil.example:7444",
            "rebind.attacker.com:7444",
            "127.0.0.1:19999",
            "127.0.0.1",
            "localhost",
            "192.168.1.99:7444",
            ".local:7444",
            "a.b.local:7444",
            "-bad.local:7444",
            "127.0.0.1:7444@evil.example",
            "127.0.0.1:0",
            "127.0.0.1:7444/path"
        ] {
            XCTAssertFalse(
                DirectNetwork.isAllowedDirectHost(host, boundPort: 7444, localIPv4s: localIPs),
                "Expected rejected Direct Host: \(host)"
            )
        }
    }

    func testInlineStatusHTMLUsesSafeJSONScriptTagBeforeHeadClose() throws {
        let template = Data("<!doctype html><html><head><title>TR</title></head><body><script src=\"/app.js\"></script></body></html>".utf8)
        let payload = Data("{\"host\":\"</script><script>alert(1)</script>\",\"amp\":\"a&b\",\"ls\":\"\u{2028}\",\"ps\":\"\u{2029}\"}".utf8)

        let renderedData = try XCTUnwrap(HostHTTPServer.inlineStatusHTML(template, statusJSON: payload))
        let rendered = String(decoding: renderedData, as: UTF8.self)

        XCTAssertTrue(rendered.contains("<script type=\"application/json\" id=\"tr-initial-status\">"))
        XCTAssertFalse(rendered.contains("window.__trInitialStatus"))
        XCTAssertFalse(rendered.contains("</script><script>alert(1)"))
        XCTAssertTrue(rendered.contains("\\u003c/script\\u003e"))
        XCTAssertTrue(rendered.contains("a\\u0026b"))
        XCTAssertTrue(rendered.contains("\\u2028"))
        XCTAssertTrue(rendered.contains("\\u2029"))

        let tagRange = try XCTUnwrap(rendered.range(of: "<script type=\"application/json\" id=\"tr-initial-status\">"))
        let headCloseRange = try XCTUnwrap(rendered.range(of: "</head>"))
        XCTAssertLessThan(tagRange.lowerBound, headCloseRange.lowerBound)
    }

    func testTailHTTPServerEnforcesSlowlorisHeaderDeadlineAndPerIPConnectionCap() async throws {
        let server = TailHTTPServer(
            host: "127.0.0.1",
            port: 0,
            timeout: 30,
            headerTimeout: 0.35,
            maxConnections: 4,
            maxConnectionsPerIP: 2
        )
        let serverTask = Task {
            try await server.run { _ in
                HostResponse(status: 200, type: "text/plain", body: Data("ok".utf8))
            }
        }
        defer { serverTask.cancel() }
        try await server.waitUntilListening()
        let boundPort = await server.listeningPort
        let port = try XCTUnwrap(boundPort)

        // 1. Idle Slowloris connection must be dropped shortly after headerTimeout (0.35s), not 30s.
        let slowClient = try TCPClient(port: port)
        try slowClient.write("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n")
        let start = Date()
        XCTAssertThrowsError(try slowClient.response())
        XCTAssertLessThan(Date().timeIntervalSince(start), 2.5, "Slowloris connection must time out near headerTimeout")
        slowClient.close()

        // 2. Per-IP concurrent connection limit (2) rejects a 3rd simultaneous connection while keeping server healthy.
        let holder1 = try TCPClient(port: port)
        let holder2 = try TCPClient(port: port)
        defer { holder1.close(); holder2.close() }
        // Wait briefly for NWListener to accept both holders.
        for _ in 0..<40 {
            if await server.activeConnectionCount >= 2 { break }
            try await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertEqual(await server.activeConnectionCount, 2)

        let overflow = try TCPClient(port: port)
        try? overflow.write("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\r\n")
        XCTAssertThrowsError(try overflow.response(), "3rd concurrent connection from same IP must be rejected")
        overflow.close()

        holder1.close()
        holder2.close()
        for _ in 0..<40 {
            if await server.activeConnectionCount == 0 { break }
            try await Task.sleep(for: .milliseconds(10))
        }

        // Fresh request succeeds once slots are released.
        let healthy = try TCPClient(port: port)
        try healthy.write("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nConnection: close\r\n\r\n")
        let resp = try healthy.response()
        XCTAssertEqual(resp.status, 200)
        XCTAssertEqual(resp.body, Data("ok".utf8))

        await server.stop()
        _ = await serverTask.result
    }

    @MainActor
    func testCopyDirectURLMarksPasteboardTransientSoClipboardSyncSkipsIt() {
        let pb = NSPasteboard.general
        let savedItems: [[NSPasteboard.PasteboardType: Data]] = (pb.pasteboardItems ?? []).map { item in
            var map: [NSPasteboard.PasteboardType: Data] = [:]
            for type in item.types {
                if let data = item.data(forType: type) { map[type] = data }
            }
            return map
        }
        defer {
            pb.clearContents()
            if !savedItems.isEmpty {
                let restored = savedItems.map { map -> NSPasteboardItem in
                    let item = NSPasteboardItem()
                    for (type, data) in map { item.setData(data, forType: type) }
                    return item
                }
                pb.writeObjects(restored)
            }
        }

        let host = HostController()
        let transfer = PlatformTransfer()
        var syncedEvents: [Data] = []
        transfer.onClipboardEvent = { syncedEvents.append($0) }

        let model = HubViewModel(
            host: host,
            onSyncTailnet: { $0() },
            onOpenPeer: { _ in },
            onPeersUpdated: { _ in },
            readRecent: { [:] }
        )
        model.directEnabled = true
        model.directPort = 7444
        model.directToken = "A3K9M7"
        model.directInterfaces = [DirectNetworkInterface(name: "en0", address: "192.168.1.42", label: "LAN · 192.168.1.42")]
        model.selectedDirectAddress = "192.168.1.42"

        model.copyDirectURL()

        XCTAssertEqual(pb.string(forType: .string), "http://192.168.1.42:7444/t/A3K9M7")
        let types = pb.types ?? []
        XCTAssertTrue(types.contains(NSPasteboard.PasteboardType("org.nspasteboard.TransientType")))

        // Clipboard sync must skip the transient Direct share URL!
        transfer.pollPasteboard()
        XCTAssertTrue(syncedEvents.isEmpty)
        XCTAssertEqual(transfer.clipboardText(), "")
    }
}
