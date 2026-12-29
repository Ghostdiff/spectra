use std::path::PathBuf;
use std::process;

fn main() {
    let args: Vec<String> = std::env::args().collect();

    if args.len() < 2 || args[1] == "--help" || args[1] == "-h" {
        print_usage();
        process::exit(0);
    }

    let mut json_output = false;
    let mut targets = Vec::new();

    for arg in &args[1..] {
        match arg.as_str() {
            "--json" | "-j" => json_output = true,
            "--help" | "-h" => {
                print_usage();
                process::exit(0);
            }
            "--version" | "-V" => {
                println!("spectra {}", env!("CARGO_PKG_VERSION"));
                process::exit(0);
            }
            _ => targets.push(PathBuf::from(arg)),
        }
    }

    if targets.is_empty() {
        eprintln!("Error: no target specified. Run `spectra --help` for usage.");
        process::exit(1);
    }

    for target in &targets {
        if !target.exists() {
            eprintln!("Error: '{}' does not exist", target.display());
            process::exit(1);
        }

        let result = spectra::scan(target);

        if json_output {
            spectra::report::print_json(&result);
        } else {
            spectra::report::print_report(&result);
        }
    }
}

fn print_usage() {
    println!("spectra — scan desktop apps for hidden telemetry and data collection");
    println!();
    println!("USAGE:");
    println!("    spectra <APP_OR_BINARY> [OPTIONS]");
    println!();
    println!("EXAMPLES:");
    println!("    spectra /Applications/SomeApp.app");
    println!("    spectra ./some-program.exe");
    println!("    spectra ./electron-app/ --json");
    println!("    spectra /usr/local/bin/tool --json > report.json");
    println!();
    println!("OPTIONS:");
    println!("    --json, -j    Output as JSON");
    println!("    --version, -V Show version");
    println!("    --help, -h    Show this help");
    println!();
    println!("DETECTS:");
    println!("    - Analytics SDKs (Mixpanel, Amplitude, Segment, PostHog, FullStory, ...)");
    println!("    - Telemetry endpoints (Google Analytics, Datadog, Sentry, ...)");
    println!("    - Device fingerprinting (MachineGuid, IOPlatformSerialNumber, CPUID, ...)");
    println!("    - Clipboard/keyboard/screen capture");
    println!("    - Browser data access (Chrome/Firefox profiles)");
    println!("    - Credential file scanning (.ssh, .aws, .gnupg, .kube)");
    println!("    - Obfuscated telemetry (eval, packed code, high-entropy regions)");
    println!("    - Browser fingerprinting (canvas, WebGL, AudioContext)");
}
