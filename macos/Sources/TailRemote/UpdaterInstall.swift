import CommonCrypto
import Foundation
import Security

final class UpdateRedirectValidator: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let allowURL: @Sendable (URL) -> Bool

    init(allowURL: @escaping @Sendable (URL) -> Bool = UpdateManifest.isTrustedDownloadURL) {
        self.allowURL = allowURL
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        guard let targetURL = request.url, allowURL(targetURL) else {
            NSLog("TailRemote updater: blocked untrusted redirect to %@", request.url?.absoluteString ?? "<nil>")
            completionHandler(nil)
            return
        }
        completionHandler(request)
    }
}

extension AppUpdater {

    #if TAILREMOTE_RELEASE_APP
    nonisolated static let defaultStrictReleaseTrust = true
    nonisolated static let defaultUseRunningProcessIdentity = true
    #else
    nonisolated static let defaultStrictReleaseTrust = false
    nonisolated static let defaultUseRunningProcessIdentity = false
    #endif

    // MARK: - Networking & Verification

    func fetchManifest(
        completion: @escaping @MainActor (Result<UpdateManifest, Error>) -> Void
    ) {
        let config = makeSessionConfiguration()
        let endpoint = manifestEndpoint
        let allowURL = allowDownloadURL
        guard allowURL(endpoint) else {
            completion(.failure(NSError(domain: "TailRemoteUpdater", code: 1, userInfo: [
                NSLocalizedDescriptionKey: "Update manifest URL is not trusted."
            ])))
            return
        }
        DispatchQueue.global(qos: .utility).async {
            config.timeoutIntervalForRequest = 10
            config.timeoutIntervalForResource = 15
            let delegate = UpdateRedirectValidator(allowURL: allowURL)
            let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
            var request = URLRequest(url: endpoint)
            request.cachePolicy = .reloadIgnoringLocalCacheData
            let task = session.dataTask(with: request) { data, response, error in
                let result: Result<UpdateManifest, Error>
                if let error {
                    result = .failure(error)
                } else if let finalURL = response?.url, !allowURL(finalURL) {
                    result = .failure(NSError(domain: "TailRemoteUpdater", code: 1, userInfo: [
                        NSLocalizedDescriptionKey: "Update manifest redirected to an untrusted host."
                    ]))
                } else if let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode), let data {
                    result = Result { try UpdateManifest(data: data) }
                } else {
                    result = .failure(NSError(domain: "TailRemoteUpdater", code: 1, userInfo: [
                        NSLocalizedDescriptionKey: "Update server returned an unexpected response."
                    ]))
                }
                DispatchQueue.main.async {
                    completion(result)
                }
            }
            task.resume()
            session.finishTasksAndInvalidate()
        }
    }

    func downloadWithFallback(
        urls: [URL],
        index: Int,
        lastError: Error?,
        opID: UInt64,
        onProgress: @escaping @Sendable (Double) -> Void,
        completion: @escaping @MainActor (Result<URL, Error>) -> Void
    ) {
        guard operationID == opID else {
            completion(.failure(URLError(.cancelled)))
            return
        }
        guard index < urls.count else {
            let err = lastError ?? NSError(domain: "TailRemoteUpdater", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "No download URL available."
            ])
            completion(.failure(err))
            return
        }
        let url = urls[index]
        guard allowDownloadURL(url) else {
            let err = NSError(domain: "TailRemoteUpdater", code: 2, userInfo: [
                NSLocalizedDescriptionKey: "Update download URL is not on an allowed HTTPS host."
            ])
            downloadWithFallback(
                urls: urls,
                index: index + 1,
                lastError: err,
                opID: opID,
                onProgress: onProgress,
                completion: completion
            )
            return
        }
        let task = downloadSingle(url: url, onProgress: onProgress) { [weak self] result in
            guard let self else {
                if case .success(let dest) = result { try? FileManager.default.removeItem(at: dest) }
                return
            }
            switch result {
            case .success(let dest):
                completion(.success(dest))
            case .failure(let error):
                if let urlError = error as? URLError, urlError.code == .cancelled {
                    completion(.failure(urlError))
                    return
                }
                NSLog("TailRemote updater: download failed from %@ (%@), trying fallback…",
                      url.absoluteString, error.localizedDescription)
                self.downloadWithFallback(
                    urls: urls,
                    index: index + 1,
                    lastError: error,
                    opID: opID,
                    onProgress: onProgress,
                    completion: completion
                )
            }
        }
        activeCancel = { task.cancel() }
    }

    private func downloadSingle(
        url: URL,
        onProgress: @escaping @Sendable (Double) -> Void,
        completion: @escaping @MainActor (Result<URL, Error>) -> Void
    ) -> URLSessionDownloadTask {
        final class ProgressState: @unchecked Sendable {
            let lock = NSLock()
            var lastReport = Date.distantPast
            var observation: NSKeyValueObservation?
        }

        let config = makeSessionConfiguration()
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 300
        let allowURL = allowDownloadURL
        let delegate = UpdateRedirectValidator(allowURL: allowURL)
        let state = ProgressState()
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        let task = session.downloadTask(with: url) { location, response, error in
            state.lock.withLock {
                state.observation?.invalidate()
                state.observation = nil
            }
            let result: Result<URL, Error>
            if let error {
                result = .failure(error)
            } else if let finalURL = response?.url, !allowURL(finalURL) {
                result = .failure(NSError(domain: "TailRemoteUpdater", code: 3, userInfo: [
                    NSLocalizedDescriptionKey: "Update download redirected to an untrusted host."
                ]))
            } else if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
                result = .failure(NSError(domain: "TailRemoteUpdater", code: 3, userInfo: [
                    NSLocalizedDescriptionKey: "Download failed with HTTP status \(http.statusCode)."
                ]))
            } else if let location {
                let ext = url.lastPathComponent.hasSuffix(".tar.xz") ? "tar.xz" : "zip"
                let dest = FileManager.default.temporaryDirectory
                    .appendingPathComponent("TailRemote-download-\(UUID().uuidString).\(ext)")
                do {
                    try FileManager.default.moveItem(at: location, to: dest)
                    onProgress(1.0)
                    result = .success(dest)
                } catch {
                    result = .failure(error)
                }
            } else {
                result = .failure(NSError(domain: "TailRemoteUpdater", code: 3, userInfo: [
                    NSLocalizedDescriptionKey: "Download did not produce a file."
                ]))
            }
            DispatchQueue.main.async {
                completion(result)
            }
        }
        let obs = task.progress.observe(\.fractionCompleted) { progress, _ in
            guard progress.totalUnitCount > 0 else { return }
            let now = Date()
            let shouldReport = state.lock.withLock { () -> Bool in
                guard now.timeIntervalSince(state.lastReport) >= 0.12 else { return false }
                state.lastReport = now
                return true
            }
            if shouldReport {
                onProgress(min(1.0, progress.fractionCompleted))
            }
        }
        state.lock.withLock { state.observation = obs }
        task.resume()
        session.finishTasksAndInvalidate()
        return task
    }

    @inline(never)
    nonisolated static func verifyAndStageUpdate(
        zipURL: URL, expectedHex: String, installedApp: InstalledAppBundle
    ) throws -> (stageDir: URL, extractedApp: URL) {
        try verifySHA256(fileURL: zipURL, expectedHex: expectedHex)
        let stageDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("TailRemote-Update-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: stageDir, withIntermediateDirectories: true)
        do {
            let extractedApp = try extractAndVerifyApp(zipURL: zipURL, into: stageDir, installedApp: installedApp)
            return (stageDir, extractedApp)
        } catch {
            try? FileManager.default.removeItem(at: stageDir)
            throw error
        }
    }

    private nonisolated static func verifySHA256(fileURL: URL, expectedHex: String) throws {
        let handle = try FileHandle(forReadingFrom: fileURL)
        defer { try? handle.close() }
        var ctx = CC_SHA256_CTX()
        CC_SHA256_Init(&ctx)
        while autoreleasepool(invoking: {
            let chunk = (try? handle.read(upToCount: 256 * 1024)) ?? Data()
            if chunk.isEmpty { return false }
            chunk.withUnsafeBytes { ptr in
                if let base = ptr.baseAddress {
                    _ = CC_SHA256_Update(&ctx, base, CC_LONG(ptr.count))
                }
            }
            return true
        }) {}
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        CC_SHA256_Final(&digest, &ctx)
        let actual = digest.map { String(format: "%02x", $0) }.joined()
        guard actual.caseInsensitiveCompare(expectedHex) == .orderedSame else {
            throw NSError(domain: "TailRemoteUpdater", code: 4, userInfo: [
                NSLocalizedDescriptionKey: "Downloaded update failed SHA-256 integrity check."
            ])
        }
    }

    private nonisolated static func extractAndVerifyApp(
        zipURL: URL, into stageDir: URL, installedApp: InstalledAppBundle
    ) throws -> URL {
        let unzip = Process()
        if zipURL.lastPathComponent.hasSuffix(".tar.xz") {
            unzip.executableURL = URL(fileURLWithPath: "/usr/bin/tar")
            unzip.arguments = ["-xJf", zipURL.path, "-C", stageDir.path]
        } else {
            unzip.executableURL = URL(fileURLWithPath: "/usr/bin/ditto")
            unzip.arguments = ["-xk", zipURL.path, stageDir.path]
        }
        unzip.standardInput = FileHandle.nullDevice
        unzip.standardOutput = FileHandle.nullDevice
        unzip.standardError = FileHandle.nullDevice
        try unzip.run()
        unzip.waitUntilExit()
        guard unzip.terminationStatus == 0 else {
            throw NSError(domain: "TailRemoteUpdater", code: 5, userInfo: [
                NSLocalizedDescriptionKey: "Could not extract update archive."
            ])
        }

        let items = try FileManager.default.contentsOfDirectory(at: stageDir, includingPropertiesForKeys: nil)
        guard let newApp = items.first(where: { $0.pathExtension == "app" }) else {
            throw NSError(domain: "TailRemoteUpdater", code: 6, userInfo: [
                NSLocalizedDescriptionKey: "Update archive did not contain TailRemote.app."
            ])
        }
        guard let stagedBundle = InstalledAppBundle.validate(appBundleURL: newApp) else {
            throw NSError(domain: "TailRemoteUpdater", code: 6, userInfo: [
                NSLocalizedDescriptionKey: "Update archive did not contain a valid TailRemote.app bundle."
            ])
        }
        guard SemVer.isNewer(stagedBundle.version, than: installedApp.version) else {
            throw NSError(domain: "TailRemoteUpdater", code: 6, userInfo: [
                NSLocalizedDescriptionKey: "Update archive version \(stagedBundle.version) is not newer than installed version \(installedApp.version)."
            ])
        }

        try verifyAppBundleSignature(stagedAppURL: newApp, installedAppURL: installedApp.bundleURL)
        return newApp
    }

    private nonisolated static func isValidAppleTeamID(_ teamID: String) -> Bool {
        guard !teamID.isEmpty, teamID.utf8.count <= 32 else { return false }
        return teamID.utf8.allSatisfy { b in
            (b >= 0x41 && b <= 0x5A) || (b >= 0x30 && b <= 0x39)
        }
    }

    private nonisolated static func copySigningIdentity(
        from staticCode: SecStaticCode
    ) -> (teamID: String?, bundleIdentifier: String?, designatedRequirement: SecRequirement?) {
        var infoRef: CFDictionary?
        var teamID: String?
        var identifier: String?
        if SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
           let info = infoRef as? [String: Any] {
            if let rawTeam = (info[kSecCodeInfoTeamIdentifier as String] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines),
               !rawTeam.isEmpty {
                teamID = rawTeam
            }
            identifier = info[kSecCodeInfoIdentifier as String] as? String
        }
        var requirement: SecRequirement?
        if SecCodeCopyDesignatedRequirement(staticCode, [], &requirement) != errSecSuccess {
            requirement = nil
        }
        return (teamID, identifier, requirement)
    }

    nonisolated static func verifyAppBundleSignature(
        stagedAppURL: URL,
        installedAppURL: URL,
        requireStrictReleaseTrust: Bool = defaultStrictReleaseTrust,
        useRunningProcessIdentity: Bool = defaultUseRunningProcessIdentity,
        assessGatekeeper: ((URL) throws -> Void)? = nil
    ) throws {
        var stagedCodeRef: SecStaticCode?
        guard SecStaticCodeCreateWithPath(stagedAppURL as CFURL, [], &stagedCodeRef) == errSecSuccess,
              let stagedCode = stagedCodeRef else {
            throw NSError(domain: "TailRemoteUpdater", code: 7, userInfo: [
                NSLocalizedDescriptionKey: "Update package failed macOS code signature verification."
            ])
        }

        let validationFlags = SecCSFlags(
            rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate
        )

        var referenceCode: SecStaticCode?
        if useRunningProcessIdentity {
            var selfCode: SecCode?
            var selfStatic: SecStaticCode?
            if SecCodeCopySelf([], &selfCode) == errSecSuccess,
               let selfCode,
               SecCodeCopyStaticCode(selfCode, [], &selfStatic) == errSecSuccess {
                referenceCode = selfStatic
            }
        } else {
            var installedCode: SecStaticCode?
            if SecStaticCodeCreateWithPath(installedAppURL as CFURL, [], &installedCode) == errSecSuccess {
                referenceCode = installedCode
            }
        }

        let referenceIdentity = referenceCode.map { copySigningIdentity(from: $0) }
        let installedTeamID = referenceIdentity?.teamID
        let installedRequirement = referenceIdentity?.designatedRequirement

        if requireStrictReleaseTrust {
            guard let teamID = installedTeamID,
                  isValidAppleTeamID(teamID),
                  let designatedReq = installedRequirement else {
                throw NSError(domain: "TailRemoteUpdater", code: 8, userInfo: [
                    NSLocalizedDescriptionKey: "Could not verify the installed app's Apple Developer ID signing requirement."
                ])
            }
            guard SecStaticCodeCheckValidity(stagedCode, validationFlags, designatedReq) == errSecSuccess else {
                throw NSError(domain: "TailRemoteUpdater", code: 8, userInfo: [
                    NSLocalizedDescriptionKey: "Update code signature does not match the installed app."
                ])
            }
            let strictReqString =
                "identifier \"\(InstalledAppBundle.expectedBundleIdentifier)\" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"\(teamID)\""
            var strictReq: SecRequirement?
            guard SecRequirementCreateWithString(strictReqString as CFString, [], &strictReq) == errSecSuccess,
                  let strictReq,
                  SecStaticCodeCheckValidity(stagedCode, validationFlags, strictReq) == errSecSuccess else {
                throw NSError(domain: "TailRemoteUpdater", code: 8, userInfo: [
                    NSLocalizedDescriptionKey: "Update package failed Apple Developer ID code signature verification."
                ])
            }
            if let assessGatekeeper {
                try assessGatekeeper(stagedAppURL)
            } else {
                try verifyGatekeeperAssessment(for: stagedAppURL)
            }
            return
        }

        if let teamID = installedTeamID {
            guard isValidAppleTeamID(teamID),
                  let designatedReq = installedRequirement else {
                throw NSError(domain: "TailRemoteUpdater", code: 8, userInfo: [
                    NSLocalizedDescriptionKey: "Could not verify the installed app's code signing requirement."
                ])
            }
            guard SecStaticCodeCheckValidity(stagedCode, validationFlags, designatedReq) == errSecSuccess else {
                throw NSError(domain: "TailRemoteUpdater", code: 8, userInfo: [
                    NSLocalizedDescriptionKey: "Update code signature does not match the installed app."
                ])
            }
            let teamReqString =
                "identifier \"\(InstalledAppBundle.expectedBundleIdentifier)\" and anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\""
            var teamReq: SecRequirement?
            guard SecRequirementCreateWithString(teamReqString as CFString, [], &teamReq) == errSecSuccess,
                  let teamReq,
                  SecStaticCodeCheckValidity(stagedCode, validationFlags, teamReq) == errSecSuccess else {
                throw NSError(domain: "TailRemoteUpdater", code: 8, userInfo: [
                    NSLocalizedDescriptionKey: "Update signature Team ID does not match the installed app."
                ])
            }
            return
        }

        guard SecStaticCodeCheckValidity(stagedCode, validationFlags, nil) == errSecSuccess else {
            throw NSError(domain: "TailRemoteUpdater", code: 7, userInfo: [
                NSLocalizedDescriptionKey: "Update package failed macOS code signature verification."
            ])
        }
        let stagedIdentity = copySigningIdentity(from: stagedCode)
        guard stagedIdentity.bundleIdentifier == InstalledAppBundle.expectedBundleIdentifier else {
            throw NSError(domain: "TailRemoteUpdater", code: 7, userInfo: [
                NSLocalizedDescriptionKey: "Update code signing identifier does not match TailRemote."
            ])
        }
    }

    private nonisolated static func verifyGatekeeperAssessment(for appURL: URL) throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/spctl")
        proc.arguments = ["--assess", "--type", "execute", appURL.path]
        proc.standardInput = FileHandle.nullDevice
        let stdout = Pipe()
        let stderr = Pipe()
        proc.standardOutput = stdout
        proc.standardError = stderr
        try proc.run()
        let errDone = DispatchSemaphore(value: 0)
        DispatchQueue.global(qos: .userInitiated).async {
            _ = stderr.fileHandleForReading.readDataToEndOfFile()
            errDone.signal()
        }
        _ = stdout.fileHandleForReading.readDataToEndOfFile()
        errDone.wait()
        proc.waitUntilExit()
        guard proc.terminationStatus == 0 else {
            throw NSError(domain: "TailRemoteUpdater", code: 8, userInfo: [
                NSLocalizedDescriptionKey: "Update package failed macOS Gatekeeper notarization assessment."
            ])
        }
    }

    nonisolated static func checkInstallWritable(for target: InstalledAppBundle) throws {
        let targetApp = target.bundleURL
        let parentDir = targetApp.deletingLastPathComponent()
        let fm = FileManager.default
        guard fm.isWritableFile(atPath: parentDir.path) && fm.isWritableFile(atPath: targetApp.path) else {
            throw NSError(domain: "TailRemoteUpdater", code: 9, userInfo: [
                NSLocalizedDescriptionKey: "Cannot update \(targetApp.lastPathComponent) in \(parentDir.path) without write permission. Move TailRemote.app to ~/Applications or install the update manually."
            ])
        }
    }

    @discardableResult
    nonisolated static func launchSwapHelper(
        newAppURL: URL,
        targetAppURL: URL,
        stageDir: URL,
        pid: Int32 = ProcessInfo.processInfo.processIdentifier,
        relaunchExecutable: String = "/usr/bin/open"
    ) throws -> Process {
        let script = """
        PID="$1";NEW_APP="$2";TARGET_APP="$3";STAGE_DIR="$4";RELAUNCH_BIN="$5"
        cleanup_stage(){
        case "$STAGE_DIR" in /*)
        base=$(/usr/bin/basename -- "$STAGE_DIR" 2>/dev/null || true)
        case "$base" in TailRemote-Update-*)
        [ "$STAGE_DIR" != "/" ] && [ "$STAGE_DIR" != "$TARGET_APP" ] && [ -d "$STAGE_DIR" ] && [ ! -L "$STAGE_DIR" ] && /bin/rm -rf -- "$STAGE_DIR" 2>/dev/null || true
        ;;esac;;esac
        }
        validate_app(){
        app="$1"
        case "$app" in /*.app);;*)return 1;;esac
        base=$(/usr/bin/basename -- "$app" 2>/dev/null || true)
        [ "$base" != ".app" ] || return 1
        [ -d "$app" ] && [ ! -L "$app" ] || return 1
        [ -d "$app/Contents" ] && [ ! -L "$app/Contents" ] || return 1
        [ -d "$app/Contents/MacOS" ] && [ ! -L "$app/Contents/MacOS" ] || return 1
        plist="$app/Contents/Info.plist"
        [ -f "$plist" ] && [ ! -L "$plist" ] || return 1
        bid=$(/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" "$plist" 2>/dev/null) || return 1
        [ "$bid" = "com.reddawn.tailremote" ] || return 1
        ptype=$(/usr/libexec/PlistBuddy -c "Print :CFBundlePackageType" "$plist" 2>/dev/null) || return 1
        [ "$ptype" = "APPL" ] || return 1
        exec_name=$(/usr/libexec/PlistBuddy -c "Print :CFBundleExecutable" "$plist" 2>/dev/null) || return 1
        case "$exec_name" in ""|"."|".."|*/*)return 1;;esac
        [ -f "$app/Contents/MacOS/$exec_name" ] && [ ! -L "$app/Contents/MacOS/$exec_name" ] || return 1
        return 0
        }
        case "$PID" in ""|*[!0-9]*)cleanup_stage;exit 1;;esac
        [ "$PID" -le 0 ] 2>/dev/null && { cleanup_stage;exit 1; }
        wait_ticks=0
        while /bin/kill -0 "$PID" 2>/dev/null; do
        wait_ticks=$((wait_ticks + 1))
        [ "$wait_ticks" -ge 150 ] && { cleanup_stage;exit 1; }
        /bin/sleep 0.2
        done
        if ! validate_app "$TARGET_APP" || ! validate_app "$NEW_APP"; then cleanup_stage;exit 1; fi
        STAGED_NEXT="${TARGET_APP%.app}.new-$$-$(/usr/bin/uuidgen).app"
        BACKUP="${TARGET_APP}.backup-$$-$(/usr/bin/uuidgen)"
        if [ ! -e "$STAGED_NEXT" ] && [ ! -L "$STAGED_NEXT" ] && [ ! -e "$BACKUP" ] && [ ! -L "$BACKUP" ]; then
        if /usr/bin/ditto "$NEW_APP" "$STAGED_NEXT" 2>/dev/null && validate_app "$STAGED_NEXT"; then
        if /bin/mv -- "$TARGET_APP" "$BACKUP" 2>/dev/null; then
        if [ ! -e "$TARGET_APP" ] && [ ! -L "$TARGET_APP" ] && /bin/mv -- "$STAGED_NEXT" "$TARGET_APP" 2>/dev/null; then
        if "$RELAUNCH_BIN" "$TARGET_APP"; then /bin/rm -rf -- "$BACKUP";cleanup_stage;exit 0; fi
        /bin/rm -rf -- "$TARGET_APP"
        fi
        [ ! -e "$TARGET_APP" ] && [ ! -L "$TARGET_APP" ] && /bin/mv -- "$BACKUP" "$TARGET_APP" 2>/dev/null || true
        fi
        fi
        /bin/rm -rf -- "$STAGED_NEXT" 2>/dev/null || true
        fi
        "$RELAUNCH_BIN" "$TARGET_APP" 2>/dev/null || true
        cleanup_stage
        exit 1
        """
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/sh")
        proc.arguments = [
            "-c", script, "tailremote-updater",
            String(pid), newAppURL.path, targetAppURL.path, stageDir.path, relaunchExecutable
        ]
        try proc.run()
        return proc
    }
}
