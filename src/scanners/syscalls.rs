use crate::{Finding, Evidence, Severity, Category};

struct SyscallSignature {
    pattern: &'static str,
    name: &'static str,
    detail: &'static str,
    severity: Severity,
    category: Category,
}

const SYSCALL_SIGS: &[SyscallSignature] = &[
    // Clipboard access
    SyscallSignature {
        pattern: "GetClipboardData",
        name: "Clipboard read (Windows)",
        detail: "Reads clipboard contents — can capture passwords, copied text, screenshots",
        severity: Severity::Critical,
        category: Category::ClipboardAccess,
    },
    SyscallSignature {
        pattern: "SetClipboardData",
        name: "Clipboard write (Windows)",
        detail: "Writes to clipboard — can inject content into user's paste buffer",
        severity: Severity::High,
        category: Category::ClipboardAccess,
    },
    SyscallSignature {
        pattern: "OpenClipboard",
        name: "Clipboard open (Windows)",
        detail: "Opens the clipboard for read/write — indicates clipboard monitoring",
        severity: Severity::High,
        category: Category::ClipboardAccess,
    },
    SyscallSignature {
        pattern: "NSPasteboard",
        name: "Clipboard access (macOS)",
        detail: "Accesses macOS pasteboard — can read/write clipboard contents",
        severity: Severity::High,
        category: Category::ClipboardAccess,
    },
    SyscallSignature {
        pattern: "clipboard.readText",
        name: "Clipboard read (Electron/Node)",
        detail: "Reads clipboard text — captures whatever user has copied",
        severity: Severity::Critical,
        category: Category::ClipboardAccess,
    },
    SyscallSignature {
        pattern: "clipboard.writeText",
        name: "Clipboard write (Electron/Node)",
        detail: "Writes to clipboard — can inject content",
        severity: Severity::High,
        category: Category::ClipboardAccess,
    },

    // Keylogging indicators
    SyscallSignature {
        pattern: "SetWindowsHookEx",
        name: "Windows hook installation",
        detail: "Installs a system hook — can intercept keyboard/mouse input (keylogger)",
        severity: Severity::Critical,
        category: Category::Keylogging,
    },
    SyscallSignature {
        pattern: "GetAsyncKeyState",
        name: "Async key state polling",
        detail: "Polls keyboard state — can detect keypresses without focus (keylogger pattern)",
        severity: Severity::Critical,
        category: Category::Keylogging,
    },
    SyscallSignature {
        pattern: "GetKeyState",
        name: "Key state check",
        detail: "Checks key state — may be used for keyboard monitoring",
        severity: Severity::Medium,
        category: Category::Keylogging,
    },
    SyscallSignature {
        pattern: "CGEventTapCreate",
        name: "macOS event tap",
        detail: "Creates an event tap — can intercept all keyboard/mouse events system-wide",
        severity: Severity::Critical,
        category: Category::Keylogging,
    },
    SyscallSignature {
        pattern: "IOHIDManager",
        name: "macOS HID manager",
        detail: "Accesses HID devices — can read raw keyboard/mouse input",
        severity: Severity::High,
        category: Category::Keylogging,
    },
    SyscallSignature {
        pattern: "globalShortcut.register",
        name: "Electron global shortcut",
        detail: "Registers global keyboard shortcuts — receives input even when unfocused",
        severity: Severity::Low,
        category: Category::Keylogging,
    },

    // Screen capture
    SyscallSignature {
        pattern: "BitBlt",
        name: "Screen capture (Windows GDI)",
        detail: "Copies screen pixels via GDI — can silently capture screenshots",
        severity: Severity::High,
        category: Category::ScreenCapture,
    },
    SyscallSignature {
        pattern: "CGWindowListCreateImage",
        name: "Screen capture (macOS)",
        detail: "Captures window/screen images — can silently screenshot your desktop",
        severity: Severity::High,
        category: Category::ScreenCapture,
    },
    SyscallSignature {
        pattern: "CGDisplayCreateImage",
        name: "Display capture (macOS)",
        detail: "Captures the entire display — takes full screenshots",
        severity: Severity::High,
        category: Category::ScreenCapture,
    },
    SyscallSignature {
        pattern: "desktopCapturer",
        name: "Screen capture (Electron)",
        detail: "Electron desktop capturer — captures screen/window content",
        severity: Severity::High,
        category: Category::ScreenCapture,
    },
    SyscallSignature {
        pattern: "navigator.mediaDevices.getDisplayMedia",
        name: "Screen capture (Web API)",
        detail: "Requests screen sharing — captures display/window/tab content",
        severity: Severity::High,
        category: Category::ScreenCapture,
    },

    // File system scanning
    SyscallSignature {
        pattern: "FindFirstFile",
        name: "Directory enumeration (Windows)",
        detail: "Enumerates files in directories — may be scanning for sensitive files",
        severity: Severity::Low,
        category: Category::FileScanning,
    },
    SyscallSignature {
        pattern: "NSFileManager",
        name: "File system access (macOS)",
        detail: "macOS file manager — accesses files and directories",
        severity: Severity::Low,
        category: Category::FileScanning,
    },
    SyscallSignature {
        pattern: ".ssh/",
        name: "SSH directory access",
        detail: "References .ssh directory — may read SSH keys or known_hosts",
        severity: Severity::Critical,
        category: Category::FileScanning,
    },
    SyscallSignature {
        pattern: ".gnupg",
        name: "GPG keyring access",
        detail: "References .gnupg directory — may read GPG/PGP private keys",
        severity: Severity::Critical,
        category: Category::FileScanning,
    },
    SyscallSignature {
        pattern: ".aws/credentials",
        name: "AWS credentials access",
        detail: "References AWS credentials file — may read access keys",
        severity: Severity::Critical,
        category: Category::FileScanning,
    },
    SyscallSignature {
        pattern: ".kube/config",
        name: "Kubernetes config access",
        detail: "References kubeconfig — may read cluster credentials",
        severity: Severity::Critical,
        category: Category::FileScanning,
    },
    SyscallSignature {
        pattern: "Chrome/User Data",
        name: "Chrome browser data access",
        detail: "References Chrome user data — may read browsing history, cookies, passwords",
        severity: Severity::Critical,
        category: Category::DataCollection,
    },
    SyscallSignature {
        pattern: "Firefox/Profiles",
        name: "Firefox profile access",
        detail: "References Firefox profiles — may read browsing history, cookies, passwords",
        severity: Severity::Critical,
        category: Category::DataCollection,
    },

    // Data exfiltration
    SyscallSignature {
        pattern: "navigator.sendBeacon",
        name: "Beacon API (silent data send)",
        detail: "Uses Beacon API to silently send data — fires even during page unload",
        severity: Severity::High,
        category: Category::NetworkBeacon,
    },
    SyscallSignature {
        pattern: "XMLHttpRequest",
        name: "XHR network request",
        detail: "Makes HTTP requests — verify these don't send telemetry data",
        severity: Severity::Info,
        category: Category::NetworkBeacon,
    },
];

pub fn scan(data: &[u8], file_name: &str, findings: &mut Vec<Finding>) {
    let text = String::from_utf8_lossy(data);

    for sig in SYSCALL_SIGS {
        if let Some(pos) = text.find(sig.pattern) {
            let context = crate::extract_context(&text, pos, sig.pattern.len(), 20, 30);

            findings.push(Finding {
                severity: sig.severity.clone(),
                category: sig.category.clone(),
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
