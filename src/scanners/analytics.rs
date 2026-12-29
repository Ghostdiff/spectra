use crate::{Finding, Evidence, Severity, Category};

struct SdkSignature {
    pattern: &'static str,
    name: &'static str,
    severity: Severity,
}

const SDK_SIGNATURES: &[SdkSignature] = &[
    // JavaScript/Electron analytics
    SdkSignature { pattern: "analytics.track(", name: "Segment Analytics SDK", severity: Severity::High },
    SdkSignature { pattern: "analytics.identify(", name: "Segment Identify call", severity: Severity::Critical },
    SdkSignature { pattern: "analytics.page(", name: "Segment Page tracking", severity: Severity::High },
    SdkSignature { pattern: "mixpanel.track(", name: "Mixpanel tracking", severity: Severity::High },
    SdkSignature { pattern: "mixpanel.identify(", name: "Mixpanel user identification", severity: Severity::Critical },
    SdkSignature { pattern: "amplitude.track(", name: "Amplitude tracking", severity: Severity::High },
    SdkSignature { pattern: "amplitude.identify(", name: "Amplitude user identification", severity: Severity::Critical },
    SdkSignature { pattern: "amplitude.setUserId(", name: "Amplitude user ID set", severity: Severity::Critical },
    SdkSignature { pattern: "posthog.capture(", name: "PostHog event capture", severity: Severity::High },
    SdkSignature { pattern: "posthog.identify(", name: "PostHog user identification", severity: Severity::Critical },
    SdkSignature { pattern: "heap.track(", name: "Heap event tracking", severity: Severity::High },
    SdkSignature { pattern: "heap.identify(", name: "Heap user identification", severity: Severity::Critical },
    SdkSignature { pattern: "pendo.track(", name: "Pendo event tracking", severity: Severity::High },
    SdkSignature { pattern: "pendo.identify(", name: "Pendo user identification", severity: Severity::Critical },
    SdkSignature { pattern: "fullstory.identify(", name: "FullStory user identification", severity: Severity::Critical },
    SdkSignature { pattern: "FS.identify(", name: "FullStory user identification", severity: Severity::Critical },
    SdkSignature { pattern: "FS.event(", name: "FullStory event tracking", severity: Severity::High },
    SdkSignature { pattern: "hotjar.identify(", name: "Hotjar user identification", severity: Severity::Critical },
    SdkSignature { pattern: "hj.identify(", name: "Hotjar user identification", severity: Severity::Critical },
    SdkSignature { pattern: "ga('send'", name: "Google Analytics event", severity: Severity::High },
    SdkSignature { pattern: "gtag('event'", name: "Google Analytics 4 event", severity: Severity::High },
    SdkSignature { pattern: "fbq('track'", name: "Facebook Pixel tracking", severity: Severity::Critical },
    SdkSignature { pattern: "Intercom('boot'", name: "Intercom boot (sends user data)", severity: Severity::High },
    SdkSignature { pattern: "window.analytics", name: "Analytics SDK global", severity: Severity::Medium },

    // Native SDK markers
    SdkSignature { pattern: "Sentry.init(", name: "Sentry SDK initialization", severity: Severity::Medium },
    SdkSignature { pattern: "Sentry.captureException(", name: "Sentry error reporting", severity: Severity::Medium },
    SdkSignature { pattern: "Bugsnag.start(", name: "Bugsnag SDK initialization", severity: Severity::Medium },
    SdkSignature { pattern: "Crashlytics", name: "Firebase Crashlytics", severity: Severity::Medium },
    SdkSignature { pattern: "FirebaseAnalytics", name: "Firebase Analytics SDK", severity: Severity::High },
    SdkSignature { pattern: "AppCenter.start(", name: "Microsoft App Center telemetry", severity: Severity::High },

    // Electron-specific telemetry
    SdkSignature { pattern: "electron-telemetry", name: "Electron Telemetry module", severity: Severity::High },
    SdkSignature { pattern: "electron-ga", name: "Electron Google Analytics", severity: Severity::High },
    SdkSignature { pattern: "@sentry/electron", name: "Sentry Electron SDK", severity: Severity::Medium },
    SdkSignature { pattern: "electron-log", name: "Electron Logger", severity: Severity::Low },
    SdkSignature { pattern: "autoUpdater", name: "Electron Auto-Updater (phones home)", severity: Severity::Medium },
    SdkSignature { pattern: "crashReporter.start(", name: "Electron Crash Reporter (sends data)", severity: Severity::High },

    // Package names in node_modules / lock files
    SdkSignature { pattern: "\"@segment/analytics", name: "Segment Analytics package", severity: Severity::High },
    SdkSignature { pattern: "\"@amplitude/analytics", name: "Amplitude Analytics package", severity: Severity::High },
    SdkSignature { pattern: "\"@mixpanel/", name: "Mixpanel package", severity: Severity::High },
    SdkSignature { pattern: "\"posthog-js\"", name: "PostHog JS package", severity: Severity::High },
    SdkSignature { pattern: "\"posthog-node\"", name: "PostHog Node package", severity: Severity::High },
    SdkSignature { pattern: "\"@fullstory/browser\"", name: "FullStory Browser package", severity: Severity::Critical },
    SdkSignature { pattern: "\"@datadog/browser-rum\"", name: "Datadog RUM package", severity: Severity::High },
    SdkSignature { pattern: "\"@sentry/browser\"", name: "Sentry Browser package", severity: Severity::Medium },
    SdkSignature { pattern: "\"@sentry/node\"", name: "Sentry Node package", severity: Severity::Medium },
    SdkSignature { pattern: "\"newrelic\"", name: "New Relic package", severity: Severity::Medium },
    SdkSignature { pattern: "\"statsig-js\"", name: "Statsig JS package", severity: Severity::High },
    SdkSignature { pattern: "\"statsig-node\"", name: "Statsig Node package", severity: Severity::High },
    SdkSignature { pattern: "\"launchdarkly-js-client", name: "LaunchDarkly package", severity: Severity::Medium },
];

pub fn scan(data: &[u8], file_name: &str, findings: &mut Vec<Finding>) {
    let text = String::from_utf8_lossy(data);

    for sig in SDK_SIGNATURES {
        if let Some(pos) = text.find(sig.pattern) {
            let context = crate::extract_context(&text, pos, sig.pattern.len(), 20, 40);

            findings.push(Finding {
                severity: sig.severity.clone(),
                category: Category::Analytics,
                title: sig.name.to_string(),
                detail: format!(
                    "Found {} — this SDK collects and transmits usage data to {}",
                    sig.pattern,
                    match sig.severity {
                        Severity::Critical => "a third-party service (includes user identification)",
                        Severity::High => "a third-party analytics service",
                        Severity::Medium => "an error/crash reporting service",
                        _ => "an external service",
                    }
                ),
                evidence: vec![Evidence {
                    file: file_name.to_string(),
                    offset: Some(pos),
                    matched: context,
                }],
            });
        }
    }
}
