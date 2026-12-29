use crate::{ScanResult, Severity};

pub fn print_report(result: &ScanResult) {
    println!();
    println!("  SPECTRA — Application Privacy Scanner");
    println!("  ======================================");
    println!();
    println!("  Target:   {}", result.target);
    println!("  Type:     {}", result.app_type);
    println!("  Files:    {}", result.files_scanned);
    println!("  Bytes:    {} KB", result.bytes_scanned / 1024);
    println!();

    if result.findings.is_empty() {
        println!("  [CLEAN] No telemetry, fingerprinting, or data collection detected.");
        println!();
        return;
    }

    let critical = result.findings.iter().filter(|f| f.severity == Severity::Critical).count();
    let high = result.findings.iter().filter(|f| f.severity == Severity::High).count();
    let medium = result.findings.iter().filter(|f| f.severity == Severity::Medium).count();
    let low = result.findings.iter().filter(|f| f.severity == Severity::Low).count();
    let info = result.findings.iter().filter(|f| f.severity == Severity::Info).count();

    println!("  FINDINGS: {} total", result.findings.len());
    if critical > 0 { println!("    CRITICAL  {critical}"); }
    if high > 0     { println!("    HIGH      {high}"); }
    if medium > 0   { println!("    MEDIUM    {medium}"); }
    if low > 0      { println!("    LOW       {low}"); }
    if info > 0     { println!("    INFO      {info}"); }
    println!();

    let grade = if critical > 0 {
        "F — Critical privacy violations detected"
    } else if high > 2 {
        "D — Multiple high-severity privacy concerns"
    } else if high > 0 {
        "C — High-severity privacy concerns found"
    } else if medium > 2 {
        "C — Several medium-severity concerns"
    } else if medium > 0 {
        "B — Minor privacy concerns"
    } else {
        "A — Low-risk findings only"
    };
    println!("  PRIVACY GRADE: {grade}");
    println!();
    println!("  ─────────────────────────────────────────────────");
    println!();

    for (i, finding) in result.findings.iter().enumerate() {
        let severity_tag = match finding.severity {
            Severity::Critical => "CRITICAL",
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
            Severity::Info => "INFO",
        };

        println!("  [{severity_tag}] #{} — {}", i + 1, finding.title);
        println!("  Category: {}", finding.category);
        println!("  {}", finding.detail);

        for ev in &finding.evidence {
            if let Some(offset) = ev.offset {
                println!("    File: {} (offset 0x{:X})", ev.file, offset);
            } else {
                println!("    File: {}", ev.file);
            }
            println!("    Match: {}", ev.matched);
        }
        println!();
    }
}

pub fn print_json(result: &ScanResult) {
    match serde_json::to_string_pretty(result) {
        Ok(json) => println!("{json}"),
        Err(e) => eprintln!("Failed to serialize: {e}"),
    }
}
