//! kobold-license-guard CLI.
//!   kobold-license-guard check   --root <repo>             fail-closed boundary gate (exit 1 on Fail)
//!   kobold-license-guard receipt --root <repo> --out <f>   write the JSON compliance receipt
use kobold_license_guard::{scan, GateVerdict, Policy};
use std::process::exit;

fn arg_after(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).cloned()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: kobold-license-guard <check|receipt> --root <repo> [--out <file>]";
    if args.len() < 2 {
        eprintln!("{usage}");
        exit(2);
    }
    let root = arg_after(&args, "--root").unwrap_or_else(|| ".".into());
    let policy = match arg_after(&args, "--policy") {
        Some(name) => Policy::by_name(&name),
        None => Policy::commercial_boundary(),
    };
    let report = scan(&root, &policy);

    match args[1].as_str() {
        "check" => {
            println!(
                "kobold-license-guard: {:?}  [{}]  license={}  gnu_boundary={:?}  (policy {})",
                report.verdict, report.project, report.crate_license, report.gnu_boundary, report.policy
            );
            for f in &report.findings {
                println!("  - [{}] {} :: {} ({})", f.severity, f.kind, f.path, f.detail);
            }
            match report.verdict {
                GateVerdict::Fail => {
                    println!("GATE: FAIL (fail-closed)");
                    exit(1);
                }
                GateVerdict::ManualReviewRequired => {
                    println!("GATE: MANUAL REVIEW REQUIRED (LGPL link / review-listed license)");
                }
                _ => println!("GATE: {:?}", report.verdict),
            }
        }
        "receipt" => {
            let json = serde_json::to_string_pretty(&report).unwrap_or_default();
            match arg_after(&args, "--out") {
                Some(out) => {
                    if let Some(parent) = std::path::Path::new(&out).parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    if let Err(e) = std::fs::write(&out, &json) {
                        eprintln!("write {out}: {e}");
                        exit(2);
                    }
                    println!("wrote {out}  verdict={:?}", report.verdict);
                }
                None => println!("{json}"),
            }
        }
        _ => {
            eprintln!("{usage}");
            exit(2);
        }
    }
}
