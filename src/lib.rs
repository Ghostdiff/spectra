pub mod scanners;
pub mod report;

use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub enum Category {
    Telemetry,
    DeviceFingerprint,
    DataCollection,
    NetworkBeacon,
    Analytics,
    Obfuscation,
    Keylogging,
    ScreenCapture,
    ClipboardAccess,
    FileScanning,
}

impl std::fmt::Display for Category {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Category::Telemetry => write!(f, "Telemetry"),
            Category::DeviceFingerprint => write!(f, "Device Fingerprint"),
            Category::DataCollection => write!(f, "Data Collection"),
            Category::NetworkBeacon => write!(f, "Network Beacon"),
            Category::Analytics => write!(f, "Analytics SDK"),
            Category::Obfuscation => write!(f, "Obfuscation"),
            Category::Keylogging => write!(f, "Keylogging"),
            Category::ScreenCapture => write!(f, "Screen Capture"),
            Category::ClipboardAccess => write!(f, "Clipboard Access"),
            Category::FileScanning => write!(f, "File Scanning"),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub category: Category,
    pub title: String,
    pub detail: String,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub file: String,
    pub offset: Option<usize>,
    pub matched: String,
}

#[derive(Debug, Serialize)]
pub struct ScanResult {
    pub target: String,
    pub app_type: AppType,
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
}

#[derive(Debug, Serialize)]
pub enum AppType {
    WindowsPE,
    MacOSApp,
    ElectronApp,
    JavaJar,
    PythonApp,
    RawBinary,
    Directory,
    Unknown,
}

impl std::fmt::Display for AppType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AppType::WindowsPE => write!(f, "Windows PE"),
            AppType::MacOSApp => write!(f, "macOS App"),
            AppType::ElectronApp => write!(f, "Electron App"),
            AppType::JavaJar => write!(f, "Java JAR"),
            AppType::PythonApp => write!(f, "Python App"),
            AppType::RawBinary => write!(f, "Binary"),
            AppType::Directory => write!(f, "Directory"),
            AppType::Unknown => write!(f, "Unknown"),
        }
    }
}

pub fn detect_app_type(path: &Path) -> AppType {
    if path.is_dir() {
        if path.extension().and_then(|e| e.to_str()) == Some("app") {
            // Check for Electron
            let resources = path.join("Contents/Resources/app.asar");
            if resources.exists() {
                return AppType::ElectronApp;
            }
            return AppType::MacOSApp;
        }
        // Check for Electron in a directory
        if path.join("resources/app.asar").exists() || path.join("resources/app").is_dir() {
            return AppType::ElectronApp;
        }
        return AppType::Directory;
    }

    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
    match ext {
        "exe" | "dll" => AppType::WindowsPE,
        "app" => AppType::MacOSApp,
        "jar" => AppType::JavaJar,
        "py" | "pyc" => AppType::PythonApp,
        _ => {
            if let Ok(data) = std::fs::read(path) {
                if data.len() >= 2 && data[0] == b'M' && data[1] == b'Z' {
                    return AppType::WindowsPE;
                }
                if data.len() >= 4 && &data[0..4] == b"\xCF\xFA\xED\xFE" {
                    return AppType::MacOSApp;
                }
                if data.len() >= 4 && &data[0..4] == b"\xCA\xFE\xBA\xBE" {
                    return AppType::JavaJar;
                }
            }
            AppType::Unknown
        }
    }
}

pub fn extract_context(text: &str, pos: usize, pattern_len: usize, before: usize, after: usize) -> String {
    let mut start = pos.saturating_sub(before);
    let mut end = (pos + pattern_len + after).min(text.len());
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    text[start..end].chars()
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '.' })
        .collect()
}

pub fn scan(path: &Path) -> ScanResult {
    let app_type = detect_app_type(path);
    let mut findings = Vec::new();
    let mut files_scanned = 0;
    let mut bytes_scanned = 0u64;

    if path.is_dir() {
        for entry in walkdir::WalkDir::new(path)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
        {
            if let Ok(data) = std::fs::read(entry.path()) {
                bytes_scanned += data.len() as u64;
                files_scanned += 1;
                let rel = entry.path().strip_prefix(path)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .to_string();
                scan_bytes(&data, &rel, &mut findings);
            }
        }
    } else if let Ok(data) = std::fs::read(path) {
        bytes_scanned = data.len() as u64;
        files_scanned = 1;
        let name = path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        scan_bytes(&data, &name, &mut findings);
    }

    // Deduplicate findings by title
    findings.sort_by(|a, b| b.severity.cmp(&a.severity));
    findings.dedup_by(|a, b| a.title == b.title && a.category == b.category);

    ScanResult {
        target: path.to_string_lossy().to_string(),
        app_type,
        findings,
        files_scanned,
        bytes_scanned,
    }
}

fn scan_bytes(data: &[u8], file_name: &str, findings: &mut Vec<Finding>) {
    scanners::domains::scan(data, file_name, findings);
    scanners::fingerprint::scan(data, file_name, findings);
    scanners::analytics::scan(data, file_name, findings);
    scanners::syscalls::scan(data, file_name, findings);
    scanners::patterns::scan(data, file_name, findings);
}
