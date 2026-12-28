//! Mobile checks: android_static, ios_plist, mobile_ssl_pinning, mobile_ai_chain, frida_mobile.
//! Static artifact analysis is pure Rust (zip reader) and does not require Frida on host.

use crate::findings::Vuln;
use serde_json::Value;

pub fn analyze_android_manifest(manifest_xml: &str, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let lower = manifest_xml.to_ascii_lowercase();
    if lower.contains("android:debuggable=\"true\"") {
        out.push(Vuln::new(
            "Android Debggable Enabled",
            "high",
            url,
            "Manifest declares android:debuggable=true",
            "Disable debuggable builds for release artifacts",
        ));
    }
    if lower.contains("android:allowbackup=\"true\"") {
        out.push(Vuln::new(
            "Android AllowBackup Enabled",
            "medium",
            url,
            "Manifest allows adb backup",
            "Set android:allowBackup=false unless explicitly required",
        ));
    }
    if lower.contains("android:usescleartexttraffic=\"true\"") {
        out.push(Vuln::new(
            "Android Cleartext Traffic Allowed",
            "medium",
            url,
            "Manifest allows cleartext traffic",
            "Enforce HTTPS with network_security_config",
        ));
    }
    let re = regex::Regex::new(r#"(?i)android:exported=["']true["']"#).unwrap();
    if re.is_match(manifest_xml) {
        out.push(Vuln::new(
            "Android Exported Component",
            "low",
            url,
            "Manifest contains exported component",
            "Review exported components and enforce permissions",
        ));
    }
    out
}

pub fn analyze_ios_plist(plist: &str, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    if plist.contains("NSAllowsArbitraryLoads") && plist.contains("<true/>") {
        out.push(Vuln::new(
            "iOS ATS Arbitrary Loads",
            "medium",
            url,
            "Info.plist enables NSAllowsArbitraryLoads",
            "Restrict App Transport Security exceptions to specific domains",
        ));
    }
    if plist.contains("UIFileSharingEnabled") && plist.contains("<true/>") {
        out.push(Vuln::new(
            "iOS File Sharing Enabled",
            "low",
            url,
            "UIFileSharingEnabled is true",
            "Disable file sharing for sensitive app data",
        ));
    }
    let re =
        regex::Regex::new(r"<key>CFBundleURLSchemes</key>\s*<array>([\s\S]*?)</array>").unwrap();
    if re.is_match(plist) {
        out.push(Vuln::new(
            "iOS Custom URL Schemes",
            "info",
            url,
            "Info.plist defines custom URL schemes",
            "Validate URL scheme handlers against hijacking",
        ));
    }
    out
}

pub fn analyze_ssl_pinning(artifact_text: &str, url: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    let lower = artifact_text.to_ascii_lowercase();
    let has_pinning = lower.contains("certificatepinner")
        || lower.contains("trustkit")
        || lower.contains("okhttp3.certificatepinn")
        || lower.contains("nspinneddomains")
        || lower.contains("sslpin");
    if !has_pinning {
        out.push(Vuln::new(
            "Mobile SSL Pinning Not Detected",
            "low",
            url,
            "No common SSL pinning indicators found in artifact strings",
            "Consider certificate/public-key pinning for sensitive mobile APIs",
        ));
    }
    out
}

pub fn mobile_attack_chain(platform: &str, package: &str, findings_count: usize) -> Vec<String> {
    let mut steps = vec![
        format!("Static analysis on {platform} artifact for {package}"),
        "Identify exported components / deep links / insecure storage".into(),
        "Validate transport security and SSL pinning".into(),
        "Check authentication/session handling on mobile API traffic".into(),
    ];
    if findings_count > 0 {
        steps.push(format!(
            "Validate {findings_count} candidate issue(s) on authorized test account"
        ));
    }
    steps
}

pub fn frida_script_template(platform: &str, package: &str) -> String {
    format!(
        "// Offline Frida hook template for {platform}:{package} (authorized lab only)\nJava.perform(function () {{\n  // Hook root/ssl bypass checks only on owned app\n  try {{ var System = Java.use('java.lang.System'); }} catch (e) {{}}\n}});\n"
    )
}

pub fn scan_mobile_text(text: &str, platform: &str, package: &str) -> Vec<Vuln> {
    let mut out = Vec::new();
    if platform == "android" {
        out.extend(analyze_android_manifest(text, package));
    } else {
        out.extend(analyze_ios_plist(text, package));
    }
    out.extend(analyze_ssl_pinning(text, package));
    for (pat, label, sev) in [
        (r"(?i)firebaseio\.com", "Firebase URL exposed", "low"),
        (
            r#"(?i)api[_-]?key\s*[:=]\s*['"][^'"]{8,}"#,
            "Hardcoded API key in mobile artifact",
            "high",
        ),
        (
            r"(?i)http://[a-z0-9.-]+",
            "Cleartext URL in mobile artifact",
            "medium",
        ),
    ] {
        if regex::Regex::new(pat)
            .map(|re| re.is_match(text))
            .unwrap_or(false)
        {
            out.push(Vuln::new(
                "Mobile Static Finding",
                sev,
                package,
                label,
                "Review and remediate hardcoded/cleartext mobile configuration",
            ));
        }
    }
    out
}

pub fn mobile_findings_to_json(v: &Vuln) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}
