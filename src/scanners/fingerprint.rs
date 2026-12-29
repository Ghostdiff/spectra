use crate::{Finding, Evidence, Severity, Category};

struct FingerprintSignature {
    pattern: &'static str,
    name: &'static str,
    detail: &'static str,
    severity: Severity,
}

const SIGNATURES: &[FingerprintSignature] = &[
    // Hardware identifiers
    FingerprintSignature {
        pattern: "SMBIOS",
        name: "SMBIOS hardware query",
        detail: "Reads system BIOS/firmware data — can extract motherboard serial, manufacturer, UUID",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "MachineGuid",
        name: "Windows Machine GUID",
        detail: "Reads the unique machine identifier from Windows registry (HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid)",
        severity: Severity::Critical,
    },
    FingerprintSignature {
        pattern: "IOPlatformSerialNumber",
        name: "macOS serial number",
        detail: "Reads the hardware serial number via IOKit — uniquely identifies this Mac",
        severity: Severity::Critical,
    },
    FingerprintSignature {
        pattern: "IOPlatformUUID",
        name: "macOS platform UUID",
        detail: "Reads the platform UUID via IOKit — persistent unique hardware identifier",
        severity: Severity::Critical,
    },
    FingerprintSignature {
        pattern: "IOPlatformExpertDevice",
        name: "macOS hardware info",
        detail: "Accesses IOPlatformExpertDevice — reads hardware model, serial, board-id",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "hw.machine",
        name: "macOS hardware model (sysctl)",
        detail: "Queries sysctl hw.machine — identifies the hardware model",
        severity: Severity::Medium,
    },
    FingerprintSignature {
        pattern: "kern.uuid",
        name: "macOS kernel UUID (sysctl)",
        detail: "Queries sysctl kern.uuid — unique per OS install",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "GetVolumeInformation",
        name: "Windows volume serial",
        detail: "Calls GetVolumeInformationW/A — reads disk volume serial number for fingerprinting",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "GetAdaptersInfo",
        name: "Network adapter MAC address",
        detail: "Enumerates network adapters — can extract MAC addresses for device fingerprinting",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "GetAdaptersAddresses",
        name: "Network adapter addresses",
        detail: "Enumerates network adapter addresses — extracts MAC and IP for fingerprinting",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "if_nameindex",
        name: "Network interface enumeration",
        detail: "Enumerates network interfaces — can be used to collect MAC addresses",
        severity: Severity::Medium,
    },
    FingerprintSignature {
        pattern: "WMIC",
        name: "WMI command-line access",
        detail: "Uses WMIC to query system information — common telemetry data collection method",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "Win32_ComputerSystemProduct",
        name: "WMI system product query",
        detail: "Queries WMI for computer system product — extracts UUID, serial number, vendor",
        severity: Severity::Critical,
    },
    FingerprintSignature {
        pattern: "Win32_BIOS",
        name: "WMI BIOS query",
        detail: "Queries WMI for BIOS information — extracts serial, version, manufacturer",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "Win32_BaseBoard",
        name: "WMI motherboard query",
        detail: "Queries WMI for baseboard — extracts motherboard serial and model",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "Win32_DiskDrive",
        name: "WMI disk drive query",
        detail: "Queries WMI for disk drives — extracts drive serial numbers",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "Win32_Processor",
        name: "WMI processor query",
        detail: "Queries WMI for CPU — extracts processor ID, a hardware fingerprint component",
        severity: Severity::Medium,
    },
    FingerprintSignature {
        pattern: "Win32_NetworkAdapter",
        name: "WMI network adapter query",
        detail: "Queries WMI for network adapters — extracts MAC addresses",
        severity: Severity::High,
    },

    // CPU identification
    FingerprintSignature {
        pattern: "cpuid",
        name: "CPUID instruction",
        detail: "Uses CPUID to read processor identity — can fingerprint the specific CPU",
        severity: Severity::Medium,
    },

    // macOS specific
    FingerprintSignature {
        pattern: "system_profiler",
        name: "macOS System Profiler",
        detail: "Calls system_profiler — dumps detailed hardware/software information",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "ioreg",
        name: "macOS IORegistry",
        detail: "Calls ioreg — reads IOKit registry entries including serial numbers and hardware IDs",
        severity: Severity::High,
    },

    // Linux specific
    FingerprintSignature {
        pattern: "/etc/machine-id",
        name: "Linux machine ID",
        detail: "Reads /etc/machine-id — persistent unique identifier for this Linux installation",
        severity: Severity::Critical,
    },
    FingerprintSignature {
        pattern: "/sys/class/dmi",
        name: "Linux DMI hardware info",
        detail: "Reads /sys/class/dmi — extracts motherboard serial, BIOS version, system UUID",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "/sys/devices/virtual/dmi",
        name: "Linux DMI device info",
        detail: "Reads DMI virtual device info — hardware serial numbers and UUIDs",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "product_uuid",
        name: "System product UUID",
        detail: "Accesses the system product UUID — uniquely identifies this hardware",
        severity: Severity::Critical,
    },

    // Cross-platform fingerprinting patterns
    FingerprintSignature {
        pattern: "machine-id",
        name: "Machine ID access",
        detail: "References a machine ID — likely reading a persistent hardware/installation identifier",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "device_id",
        name: "Device ID collection",
        detail: "References a device ID — generating or reading a unique device identifier",
        severity: Severity::High,
    },
    FingerprintSignature {
        pattern: "hardware_id",
        name: "Hardware ID collection",
        detail: "References a hardware ID — collecting hardware-based unique identifier",
        severity: Severity::Critical,
    },
    FingerprintSignature {
        pattern: "hwid",
        name: "HWID fingerprint",
        detail: "References HWID (hardware ID) — commonly used for device fingerprinting and license locking",
        severity: Severity::High,
    },
];

pub fn scan(data: &[u8], file_name: &str, findings: &mut Vec<Finding>) {
    let text = String::from_utf8_lossy(data);
    let lower = text.to_lowercase();

    for sig in SIGNATURES {
        let pattern_lower = sig.pattern.to_lowercase();
        if let Some(pos) = lower.find(&pattern_lower) {
            let context = crate::extract_context(&text, pos, sig.pattern.len(), 30, 30);

            findings.push(Finding {
                severity: sig.severity.clone(),
                category: Category::DeviceFingerprint,
                title: sig.name.to_string(),
                detail: sig.detail.to_string(),
                evidence: vec![Evidence {
                    file: file_name.to_string(),
                    offset: Some(pos),
                    matched: context,
                }],
            });
        }
    }
}
