use crate::{Finding, Evidence, Severity, Category};

struct ObfuscationPattern {
    pattern: &'static str,
    name: &'static str,
    detail: &'static str,
    severity: Severity,
    category: Category,
}

const OBFUSCATION_PATTERNS: &[ObfuscationPattern] = &[
    // Base64-encoded URLs/domains (common for hiding telemetry endpoints)
    ObfuscationPattern {
        pattern: "atob(",
        name: "Base64 decode call",
        detail: "Decodes base64 at runtime — often used to hide telemetry URLs from static analysis",
        severity: Severity::Medium,
        category: Category::Obfuscation,
    },
    ObfuscationPattern {
        pattern: "Buffer.from(",
        name: "Buffer decode (Node.js)",
        detail: "Decodes encoded data at runtime — may hide telemetry endpoints or data payloads",
        severity: Severity::Low,
        category: Category::Obfuscation,
    },

    // Obfuscated/packed code indicators
    ObfuscationPattern {
        pattern: "eval(",
        name: "Dynamic code execution",
        detail: "Executes dynamically constructed code — commonly used to hide malicious behavior",
        severity: Severity::High,
        category: Category::Obfuscation,
    },
    ObfuscationPattern {
        pattern: "new Function(",
        name: "Dynamic function creation",
        detail: "Creates function from string — bypasses static analysis of behavior",
        severity: Severity::High,
        category: Category::Obfuscation,
    },
    ObfuscationPattern {
        pattern: "String.fromCharCode",
        name: "Character code string building",
        detail: "Builds strings from char codes — common obfuscation to hide URLs or identifiers",
        severity: Severity::Medium,
        category: Category::Obfuscation,
    },

    // Tracking pixel patterns
    ObfuscationPattern {
        pattern: "1x1",
        name: "Tracking pixel indicator",
        detail: "References a 1x1 image — classic web tracking pixel pattern",
        severity: Severity::Low,
        category: Category::Telemetry,
    },
    ObfuscationPattern {
        pattern: "pixel.gif",
        name: "Tracking pixel GIF",
        detail: "References a pixel.gif — tracking beacon",
        severity: Severity::High,
        category: Category::Telemetry,
    },
    ObfuscationPattern {
        pattern: "beacon.gif",
        name: "Beacon tracking GIF",
        detail: "References a beacon.gif — web tracking beacon",
        severity: Severity::High,
        category: Category::Telemetry,
    },

    // Data serialization for exfiltration
    ObfuscationPattern {
        pattern: "navigator.userAgent",
        name: "User-Agent collection",
        detail: "Reads the browser user-agent — commonly sent with analytics for browser fingerprinting",
        severity: Severity::Medium,
        category: Category::DeviceFingerprint,
    },
    ObfuscationPattern {
        pattern: "navigator.platform",
        name: "Platform detection",
        detail: "Reads the platform string — contributes to browser/device fingerprinting",
        severity: Severity::Medium,
        category: Category::DeviceFingerprint,
    },
    ObfuscationPattern {
        pattern: "navigator.hardwareConcurrency",
        name: "CPU core count detection",
        detail: "Reads CPU core count — device fingerprinting signal",
        severity: Severity::High,
        category: Category::DeviceFingerprint,
    },
    ObfuscationPattern {
        pattern: "navigator.deviceMemory",
        name: "Device memory detection",
        detail: "Reads device RAM — device fingerprinting signal",
        severity: Severity::High,
        category: Category::DeviceFingerprint,
    },
    ObfuscationPattern {
        pattern: "screen.width",
        name: "Screen resolution collection",
        detail: "Reads screen dimensions — commonly used for device fingerprinting",
        severity: Severity::Medium,
        category: Category::DeviceFingerprint,
    },
    ObfuscationPattern {
        pattern: "canvas.toDataURL",
        name: "Canvas fingerprinting",
        detail: "Exports canvas pixels — classic browser fingerprinting technique (renders differently per GPU/driver)",
        severity: Severity::Critical,
        category: Category::DeviceFingerprint,
    },
    ObfuscationPattern {
        pattern: "toDataURL(",
        name: "Canvas fingerprinting (variant)",
        detail: "Exports canvas to data URL — browser fingerprinting technique",
        severity: Severity::High,
        category: Category::DeviceFingerprint,
    },
    ObfuscationPattern {
        pattern: "AudioContext",
        name: "Audio fingerprinting",
        detail: "Creates AudioContext — audio processing fingerprinting technique (unique per device)",
        severity: Severity::High,
        category: Category::DeviceFingerprint,
    },
    ObfuscationPattern {
        pattern: "WebGLRenderingContext",
        name: "WebGL fingerprinting",
        detail: "Accesses WebGL context — GPU-based fingerprinting technique",
        severity: Severity::High,
        category: Category::DeviceFingerprint,
    },
    ObfuscationPattern {
        pattern: "WEBGL_debug_renderer_info",
        name: "WebGL GPU info extraction",
        detail: "Reads GPU vendor/renderer — high-entropy device fingerprint",
        severity: Severity::Critical,
        category: Category::DeviceFingerprint,
    },

    // Geolocation
    ObfuscationPattern {
        pattern: "navigator.geolocation",
        name: "Geolocation access",
        detail: "Requests device location — tracks physical position",
        severity: Severity::Critical,
        category: Category::DataCollection,
    },
    ObfuscationPattern {
        pattern: "getCurrentPosition",
        name: "GPS position request",
        detail: "Gets current GPS coordinates — precise location tracking",
        severity: Severity::Critical,
        category: Category::DataCollection,
    },
    ObfuscationPattern {
        pattern: "watchPosition",
        name: "Continuous location tracking",
        detail: "Watches position changes — continuous location monitoring",
        severity: Severity::Critical,
        category: Category::DataCollection,
    },

    // Camera/microphone
    ObfuscationPattern {
        pattern: "getUserMedia",
        name: "Camera/microphone access",
        detail: "Requests camera or microphone — can record audio/video",
        severity: Severity::Critical,
        category: Category::DataCollection,
    },
    ObfuscationPattern {
        pattern: "enumerateDevices",
        name: "Media device enumeration",
        detail: "Lists cameras/microphones — device fingerprinting and surveillance capability",
        severity: Severity::High,
        category: Category::DeviceFingerprint,
    },
];

pub fn scan(data: &[u8], file_name: &str, findings: &mut Vec<Finding>) {
    let text = String::from_utf8_lossy(data);

    for pat in OBFUSCATION_PATTERNS {
        if let Some(pos) = text.find(pat.pattern) {
            let context = crate::extract_context(&text, pos, pat.pattern.len(), 20, 40);

            findings.push(Finding {
                severity: pat.severity.clone(),
                category: pat.category.clone(),
                title: pat.name.to_string(),
                detail: pat.detail.to_string(),
                evidence: vec![Evidence {
                    file: file_name.to_string(),
                    offset: Some(pos),
                    matched: context,
                }],
            });
        }
    }

    scan_entropy_regions(data, file_name, findings);
}

fn scan_entropy_regions(data: &[u8], file_name: &str, findings: &mut Vec<Finding>) {
    if data.len() < 1024 {
        return;
    }
    let block_size = 4096;
    let mut high_entropy_blocks = 0;
    let mut total_blocks = 0;

    for chunk in data.chunks(block_size) {
        if chunk.len() < 256 {
            continue;
        }
        total_blocks += 1;
        let entropy = shannon_entropy(chunk);
        if entropy > 7.5 {
            high_entropy_blocks += 1;
        }
    }

    if total_blocks > 0 {
        let ratio = high_entropy_blocks as f64 / total_blocks as f64;
        if ratio > 0.3 && high_entropy_blocks > 5 {
            findings.push(Finding {
                severity: Severity::Medium,
                category: Category::Obfuscation,
                title: "High-entropy regions detected".to_string(),
                detail: format!(
                    "{high_entropy_blocks}/{total_blocks} blocks ({:.0}%) have entropy > 7.5 bits/byte — may contain encrypted, compressed, or obfuscated data hiding telemetry payloads",
                    ratio * 100.0
                ),
                evidence: vec![Evidence {
                    file: file_name.to_string(),
                    offset: None,
                    matched: format!("{high_entropy_blocks} high-entropy blocks"),
                }],
            });
        }
    }
}

fn shannon_entropy(data: &[u8]) -> f64 {
    let mut freq = [0u64; 256];
    for &b in data {
        freq[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &count in &freq {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}
