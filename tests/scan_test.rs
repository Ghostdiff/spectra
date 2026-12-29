use spectra::*;

#[test]
fn detects_analytics_domain() {
    let data = b"connecting to https://mixpanel.com/api/track for event data";
    let mut findings = Vec::new();
    scanners::domains::scan(data, "test.js", &mut findings);
    assert!(!findings.is_empty(), "should detect mixpanel.com");
    assert_eq!(findings[0].category, Category::Analytics);
}

#[test]
fn detects_fingerprint_machine_guid() {
    let data = b"reading HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid for license check";
    let mut findings = Vec::new();
    scanners::fingerprint::scan(data, "app.exe", &mut findings);
    assert!(findings.iter().any(|f| f.title == "Windows Machine GUID"));
}

#[test]
fn detects_fingerprint_ioplatform() {
    let data = b"IOPlatformSerialNumber used for device binding";
    let mut findings = Vec::new();
    scanners::fingerprint::scan(data, "app", &mut findings);
    assert!(findings.iter().any(|f| f.title == "macOS serial number"));
}

#[test]
fn detects_analytics_sdk_calls() {
    let data = b"analytics.identify(userId, traits)";
    let mut findings = Vec::new();
    scanners::analytics::scan(data, "index.js", &mut findings);
    assert!(!findings.is_empty(), "should detect analytics.identify");
    assert!(findings[0].severity == Severity::Critical);
}

#[test]
fn detects_clipboard_read() {
    let data = b"const text = clipboard.readText()";
    let mut findings = Vec::new();
    scanners::syscalls::scan(data, "main.js", &mut findings);
    assert!(findings.iter().any(|f| f.category == Category::ClipboardAccess));
}

#[test]
fn detects_keylogger_hook() {
    let data = b"SetWindowsHookEx(WH_KEYBOARD_LL, KeyboardProc, hMod, 0)";
    let mut findings = Vec::new();
    scanners::syscalls::scan(data, "app.dll", &mut findings);
    assert!(findings.iter().any(|f| f.category == Category::Keylogging));
    assert!(findings[0].severity == Severity::Critical);
}

#[test]
fn detects_canvas_fingerprint() {
    let data = b"var fp = canvas.toDataURL('image/png')";
    let mut findings = Vec::new();
    scanners::patterns::scan(data, "tracker.js", &mut findings);
    assert!(findings.iter().any(|f| f.title.contains("Canvas fingerprinting")));
}

#[test]
fn detects_ssh_access() {
    let data = b"reading keys from ~/.ssh/id_rsa for deployment";
    let mut findings = Vec::new();
    scanners::syscalls::scan(data, "deploy.js", &mut findings);
    assert!(findings.iter().any(|f| f.title == "SSH directory access"));
    assert!(findings[0].severity == Severity::Critical);
}

#[test]
fn clean_binary_no_findings() {
    let data = b"Hello world! This is a normal application with nothing suspicious.";
    let mut findings = Vec::new();
    scanners::domains::scan(data, "clean.bin", &mut findings);
    scanners::fingerprint::scan(data, "clean.bin", &mut findings);
    scanners::analytics::scan(data, "clean.bin", &mut findings);
    scanners::syscalls::scan(data, "clean.bin", &mut findings);
    scanners::patterns::scan(data, "clean.bin", &mut findings);
    assert!(findings.is_empty(), "clean binary should have no findings");
}

#[test]
fn detects_app_type_pe() {
    let tmp = std::env::temp_dir().join("spectra_test_pe.exe");
    let mut pe_data = vec![0u8; 512];
    pe_data[0] = b'M';
    pe_data[1] = b'Z';
    std::fs::write(&tmp, &pe_data).unwrap();
    let app_type = detect_app_type(&tmp);
    std::fs::remove_file(&tmp).ok();
    assert!(matches!(app_type, AppType::WindowsPE));
}

#[test]
fn detects_app_type_macho() {
    let tmp = std::env::temp_dir().join("spectra_test_macho");
    let mut macho_data = vec![0u8; 512];
    macho_data[0] = 0xCF;
    macho_data[1] = 0xFA;
    macho_data[2] = 0xED;
    macho_data[3] = 0xFE;
    std::fs::write(&tmp, &macho_data).unwrap();
    let app_type = detect_app_type(&tmp);
    std::fs::remove_file(&tmp).ok();
    assert!(matches!(app_type, AppType::MacOSApp));
}

#[test]
fn scan_directory_walks_files() {
    let dir = std::env::temp_dir().join("spectra_test_dir");
    std::fs::create_dir_all(&dir).ok();
    std::fs::write(dir.join("telemetry.js"), b"mixpanel.track('event', {})").unwrap();
    std::fs::write(dir.join("clean.txt"), b"nothing here").unwrap();
    let result = scan(&dir);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(result.files_scanned, 2);
    assert!(!result.findings.is_empty());
}

#[test]
fn handles_binary_data_without_panic() {
    // Raw binary with non-UTF8 bytes interspersed with a pattern
    let mut data = vec![0xFF, 0xFE, 0x80, 0x90];
    data.extend_from_slice(b"mixpanel.com");
    data.extend_from_slice(&[0xFF, 0xFE, 0x80, 0x90, 0x00, 0x01]);
    let mut findings = Vec::new();
    scanners::domains::scan(&data, "binary.dat", &mut findings);
    assert!(!findings.is_empty(), "should find pattern in binary data");
}

#[test]
fn severity_ordering() {
    assert!(Severity::Critical > Severity::High);
    assert!(Severity::High > Severity::Medium);
    assert!(Severity::Medium > Severity::Low);
    assert!(Severity::Low > Severity::Info);
}

#[test]
fn multiple_findings_in_same_file() {
    let data = b"mixpanel.com sentry.io clipboard.readText() MachineGuid SetWindowsHookEx";
    let result = scan_data(data, "multi.js");
    assert!(result.len() >= 4, "should find multiple different findings");
}

fn scan_data(data: &[u8], file_name: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    scanners::domains::scan(data, file_name, &mut findings);
    scanners::fingerprint::scan(data, file_name, &mut findings);
    scanners::analytics::scan(data, file_name, &mut findings);
    scanners::syscalls::scan(data, file_name, &mut findings);
    scanners::patterns::scan(data, file_name, &mut findings);
    findings
}
