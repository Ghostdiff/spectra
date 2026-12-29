use crate::{Finding, Evidence, Severity, Category};

struct TrackerDomain {
    domain: &'static str,
    name: &'static str,
    severity: Severity,
    category: Category,
}

const TRACKER_DOMAINS: &[TrackerDomain] = &[
    // Analytics & telemetry platforms
    TrackerDomain { domain: "mixpanel.com", name: "Mixpanel", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "amplitude.com", name: "Amplitude", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "segment.io", name: "Segment", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "segment.com", name: "Segment", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "analytics.google.com", name: "Google Analytics", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "google-analytics.com", name: "Google Analytics", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "googletagmanager.com", name: "Google Tag Manager", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "fullstory.com", name: "FullStory", severity: Severity::Critical, category: Category::Analytics },
    TrackerDomain { domain: "hotjar.com", name: "Hotjar", severity: Severity::Critical, category: Category::Analytics },
    TrackerDomain { domain: "heap.io", name: "Heap Analytics", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "heapanalytics.com", name: "Heap Analytics", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "posthog.com", name: "PostHog", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "plausible.io", name: "Plausible", severity: Severity::Low, category: Category::Analytics },
    TrackerDomain { domain: "statsig.com", name: "Statsig", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "launchdarkly.com", name: "LaunchDarkly", severity: Severity::Medium, category: Category::Analytics },
    TrackerDomain { domain: "split.io", name: "Split.io", severity: Severity::Medium, category: Category::Analytics },
    TrackerDomain { domain: "optimizely.com", name: "Optimizely", severity: Severity::Medium, category: Category::Analytics },
    TrackerDomain { domain: "pendo.io", name: "Pendo", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "intercom.io", name: "Intercom", severity: Severity::Medium, category: Category::Telemetry },
    TrackerDomain { domain: "appsflyer.com", name: "AppsFlyer", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "adjust.com", name: "Adjust", severity: Severity::High, category: Category::Analytics },
    TrackerDomain { domain: "branch.io", name: "Branch", severity: Severity::High, category: Category::Analytics },

    // Error tracking / telemetry (often includes device info)
    TrackerDomain { domain: "sentry.io", name: "Sentry", severity: Severity::Medium, category: Category::Telemetry },
    TrackerDomain { domain: "bugsnag.com", name: "Bugsnag", severity: Severity::Medium, category: Category::Telemetry },
    TrackerDomain { domain: "crashlytics.com", name: "Crashlytics", severity: Severity::Medium, category: Category::Telemetry },
    TrackerDomain { domain: "raygun.com", name: "Raygun", severity: Severity::Medium, category: Category::Telemetry },
    TrackerDomain { domain: "rollbar.com", name: "Rollbar", severity: Severity::Medium, category: Category::Telemetry },
    TrackerDomain { domain: "datadoghq.com", name: "Datadog", severity: Severity::Medium, category: Category::Telemetry },
    TrackerDomain { domain: "newrelic.com", name: "New Relic", severity: Severity::Medium, category: Category::Telemetry },
    TrackerDomain { domain: "elastic.co", name: "Elastic APM", severity: Severity::Low, category: Category::Telemetry },

    // Advertising & tracking
    TrackerDomain { domain: "doubleclick.net", name: "DoubleClick", severity: Severity::Critical, category: Category::Telemetry },
    TrackerDomain { domain: "facebook.com/tr", name: "Facebook Pixel", severity: Severity::Critical, category: Category::Telemetry },
    TrackerDomain { domain: "connect.facebook.net", name: "Facebook SDK", severity: Severity::High, category: Category::Telemetry },
    TrackerDomain { domain: "ads.google.com", name: "Google Ads", severity: Severity::Critical, category: Category::Telemetry },
    TrackerDomain { domain: "app-measurement.com", name: "Firebase Analytics", severity: Severity::High, category: Category::Analytics },

    // Device fingerprinting services
    TrackerDomain { domain: "fingerprintjs.com", name: "FingerprintJS", severity: Severity::Critical, category: Category::DeviceFingerprint },
    TrackerDomain { domain: "fpjs.io", name: "FingerprintJS", severity: Severity::Critical, category: Category::DeviceFingerprint },
    TrackerDomain { domain: "deviceatlas.com", name: "DeviceAtlas", severity: Severity::Critical, category: Category::DeviceFingerprint },
    TrackerDomain { domain: "iovation.com", name: "iovation", severity: Severity::Critical, category: Category::DeviceFingerprint },
    TrackerDomain { domain: "threatmetrix.com", name: "ThreatMetrix", severity: Severity::Critical, category: Category::DeviceFingerprint },

    // Phone-home / license check (suspicious in context)
    TrackerDomain { domain: "telemetry.", name: "Telemetry endpoint", severity: Severity::High, category: Category::Telemetry },
    TrackerDomain { domain: "/collect", name: "Data collection endpoint", severity: Severity::Medium, category: Category::DataCollection },
    TrackerDomain { domain: "/beacon", name: "Beacon endpoint", severity: Severity::High, category: Category::NetworkBeacon },
    TrackerDomain { domain: "/ping", name: "Ping/heartbeat endpoint", severity: Severity::Low, category: Category::NetworkBeacon },
    TrackerDomain { domain: "/track", name: "Tracking endpoint", severity: Severity::High, category: Category::Telemetry },
    TrackerDomain { domain: "/analytics", name: "Analytics endpoint", severity: Severity::Medium, category: Category::Analytics },
    TrackerDomain { domain: "/telemetry", name: "Telemetry endpoint", severity: Severity::High, category: Category::Telemetry },
    TrackerDomain { domain: "/metrics", name: "Metrics endpoint", severity: Severity::Low, category: Category::Telemetry },
    TrackerDomain { domain: "/event", name: "Event reporting endpoint", severity: Severity::Medium, category: Category::Telemetry },
    TrackerDomain { domain: "/usage", name: "Usage reporting endpoint", severity: Severity::Medium, category: Category::Telemetry },
];

pub fn scan(data: &[u8], file_name: &str, findings: &mut Vec<Finding>) {
    let text = String::from_utf8_lossy(data);

    for tracker in TRACKER_DOMAINS {
        if let Some(pos) = text.find(tracker.domain) {
            // Extract context around the match
            let clean_context = crate::extract_context(&text, pos, tracker.domain.len(), 40, 40);

            findings.push(Finding {
                severity: tracker.severity.clone(),
                category: tracker.category.clone(),
                title: format!("{} detected", tracker.name),
                detail: format!(
                    "Found reference to {} ({}) — {}",
                    tracker.domain,
                    tracker.name,
                    match tracker.category {
                        Category::Analytics => "sends usage data to third-party analytics",
                        Category::Telemetry => "reports telemetry/diagnostics to external server",
                        Category::DeviceFingerprint => "device fingerprinting service — uniquely identifies your machine",
                        Category::NetworkBeacon => "sends periodic beacons to external server",
                        Category::DataCollection => "collects and transmits user data",
                        _ => "communicates with external tracking service",
                    }
                ),
                evidence: vec![Evidence {
                    file: file_name.to_string(),
                    offset: Some(pos),
                    matched: clean_context,
                }],
            });
        }
    }

    // Scan for raw URL patterns that look like telemetry
    let url_re = regex::Regex::new(r"https?://[a-zA-Z0-9._-]+(/[a-zA-Z0-9._/-]*)").unwrap();
    for m in url_re.find_iter(&text) {
        let url = m.as_str();
        // Skip already-matched tracker domains
        if TRACKER_DOMAINS.iter().any(|t| url.contains(t.domain)) {
            continue;
        }
        // Flag suspicious URL paths
        let suspicious_paths = [
            "/api/v1/collect", "/api/v1/track", "/api/v1/event",
            "/api/collect", "/api/track", "/api/events",
            "/ingest", "/report", "/heartbeat",
            "/device-info", "/machine-id", "/fingerprint",
            "/checkin", "/register-device", "/phone-home",
        ];
        for path in &suspicious_paths {
            if url.contains(path) {
                findings.push(Finding {
                    severity: Severity::High,
                    category: Category::Telemetry,
                    title: format!("Suspicious endpoint: {path}"),
                    detail: format!("URL '{url}' contains suspicious path '{path}' — may be used for telemetry or device tracking"),
                    evidence: vec![Evidence {
                        file: file_name.to_string(),
                        offset: Some(m.start()),
                        matched: url.to_string(),
                    }],
                });
                break;
            }
        }
    }
}
