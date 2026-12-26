import AppKit
import Foundation

enum AITroubleshoot {
    static let skillURL = "https://tailremote.com/SKILL.md"

    private static let redactionRules: [(regex: NSRegularExpression, template: String)] = {
        let specs: [(String, String)] = [
            (#"(?i)\btoken=[^\s&'"`,;)\]]+"#, "token=<redacted>"),
            (#"(?i)\btr_direct=[^\s&'"`,;)\]]+"#, "tr_direct=<redacted>"),
            (#"(?i)\bX-TailRemote-Local\s*:\s*\S+"#, "X-TailRemote-Local: <redacted>"),
            (#"/[tT]/[A-Za-z0-9-]+"#, "/t/<redacted>"),
            (#"(?i)\bhttps?://[A-Za-z0-9.-]+\.ts\.net(?::\d+)?(?:/[^\s'"`,;)\]]*)?"#, "https://<redacted>.ts.net"),
            (#"(?i)\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\.ts\.net(?::\d+)?"#, "<redacted>.ts.net")
        ]
        return specs.compactMap { pattern, template in
            guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
            return (regex, template)
        }
    }()

    static func redact(_ text: String) -> String {
        var result = text
        for rule in redactionRules {
            let range = NSRange(result.startIndex..<result.endIndex, in: result)
            result = rule.regex.stringByReplacingMatches(in: result, options: [], range: range, withTemplate: rule.template)
        }
        return result
    }

    static var platformDescription: String {
        let v = ProcessInfo.processInfo.operatingSystemVersion
        #if arch(arm64)
        let arch = "arm64"
        #else
        let arch = "x86_64"
        #endif
        return "macOS \(v.majorVersion).\(v.minorVersion).\(v.patchVersion) (\(arch))"
    }

    static var appVersion: String {
        (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String) ?? "1.0.0"
    }

    static func buildPrompt(
        context: String,
        error: String,
        status: String,
        langCode: String,
        platform: String = platformDescription,
        version: String = appVersion
    ) -> String {
        let isZh = langCode == "zh-Hans" || langCode == "zh-Hant"
        let cleanContext = redact(context)
        let cleanError = redact(error)
        let cleanStatus = redact(status)
        if isZh {
            return """
            参考 \(skillURL) 排查以下问题：
            平台: \(platform)
            版本: \(version)
            场景: \(cleanContext)
            错误: \(cleanError)
            状态: \(cleanStatus)
            """
        }
        return """
        Troubleshoot this issue using \(skillURL):
        Platform: \(platform)
        Version: \(version)
        Context: \(cleanContext)
        Error: \(cleanError)
        Status: \(cleanStatus)
        """
    }

    @MainActor
    static func copyPrompt(context: String, error: String, status: String) {
        let prompt = buildPrompt(
            context: context,
            error: error,
            status: status,
            langCode: AppLanguage.shared.resolvedCode
        )
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(prompt, forType: .string)
    }

    /// Returns true for simple prerequisite prompts that have clear user actions
    /// (install/login Tailscale, or enable HTTPS in Admin Console).
    static func isSimpleTailscalePrerequisite(_ error: String) -> Bool {
        error.contains("login.tailscale.com/admin/dns")
            || error == TSAccess.AccessError.notInstalled.errorDescription
            || error == "Connect Tailscale to continue."
            || error == "Connect to Tailscale."
            || error == TSAccess.AccessError.reconnecting.errorDescription
    }
}
