mod agent;
#[cfg(target_os = "macos")]
mod app;
mod assets;
mod clamav;
mod compile;
mod engine;
mod intel;
mod iocs;
mod packages;
mod realtime;
mod report;
mod scan;
mod store;
mod ui;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "vigil",
    version,
    about = "Vigil: ClamAV signatures and supply-chain checks from vulnerabilities.md"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Parse and schema-check the intel file (and load it through ClamAV if available)
    Validate {
        #[arg(long, default_value = DEFAULT_INTEL)]
        intel: PathBuf,
    },
    /// Write custom.hsb, custom.yar, packages.json, iocs.json
    Compile {
        #[arg(long, default_value = DEFAULT_INTEL)]
        intel: PathBuf,
        #[arg(long, default_value = ".vigil")]
        out: PathBuf,
    },
    /// Scan PATH: ClamAV (or sha256 fallback), npm packages, IOCs
    Scan {
        path: PathBuf,
        #[arg(long, default_value = DEFAULT_INTEL)]
        intel: PathBuf,
        /// Machine-readable report
        #[arg(long)]
        json: bool,
        /// Skip ClamAV; match ## Hashes with the built-in sha256 matcher
        #[arg(long)]
        no_clamav: bool,
        /// Directory holding ClamAV's default database (*.cvd/*.cld)
        #[arg(long)]
        clamav_db: Option<PathBuf>,
    },
    /// Local web UI on 127.0.0.1 (scan a folder, update the threat list)
    Ui {
        #[arg(long, default_value = DEFAULT_INTEL)]
        intel: PathBuf,
        #[arg(long, default_value_t = 7878)]
        port: u16,
        /// Do not open the browser
        #[arg(long)]
        no_open: bool,
    },
    /// Native macOS window around the same UI (see scripts/make-app.sh for Vigil.app)
    #[cfg(target_os = "macos")]
    App {
        /// Defaults to ~/Developer/vigil-av/vulnerabilities.md when it exists
        #[arg(long)]
        intel: Option<PathBuf>,
    },
}

const VIGIL_DIR: &str = ".vigil";
// shortcut: baked-in path to the checkout this binary was built from; set --intel if you move the binary.
const DEFAULT_INTEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../vulnerabilities.md");

fn load_intel(path: &Path) -> Result<std::result::Result<intel::Intel, Vec<intel::ParseError>>> {
    let text = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let (intel, errs) = intel::parse(&text);
    Ok(if errs.is_empty() {
        Ok(intel)
    } else {
        Err(errs)
    })
}

fn print_errors(path: &Path, errs: &[intel::ParseError]) {
    eprintln!("{}: {} error(s)", path.display(), errs.len());
    for e in errs {
        eprintln!("  {e}");
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    match cli.cmd {
        Cmd::Validate { intel: path } => {
            let intel = match load_intel(&path)? {
                Ok(i) => i,
                Err(errs) => {
                    print_errors(&path, &errs);
                    return Ok(ExitCode::from(2));
                }
            };
            let mut engine = "schema only";
            if let Some(bin) = clamav::find_clamscan() {
                engine = "schema + ClamAV";
                let errs: Vec<intel::ParseError> = clamav::validate_with_clamav(&bin, &intel)
                    .into_iter()
                    .map(|(line, msg)| intel::ParseError { line, msg })
                    .collect();
                if !errs.is_empty() {
                    print_errors(&path, &errs);
                    return Ok(ExitCode::from(2));
                }
            } else {
                eprintln!("warning: clamscan not found; YARA not compiled (schema check only)");
            }
            println!(
                "ok ({engine}): {} hashes, {} packages, {} domains, {} yara rules",
                intel.hashes.len(),
                intel.packages.len(),
                intel.domains.len(),
                intel.yara.iter().map(|b| b.rules.len()).sum::<usize>()
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Compile { intel: path, out } => {
            let intel = match load_intel(&path)? {
                Ok(i) => i,
                Err(errs) => {
                    print_errors(&path, &errs);
                    return Ok(ExitCode::from(2));
                }
            };
            compile::write(&intel, &out)?;
            println!(
                "wrote {}/{{custom.hsb,custom.yar,packages.json,iocs.json}}",
                out.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Scan {
            path,
            intel: ipath,
            json,
            no_clamav,
            clamav_db,
        } => {
            let intel = match load_intel(&ipath)? {
                Ok(i) => i,
                Err(errs) => {
                    print_errors(&ipath, &errs);
                    return Ok(ExitCode::from(2));
                }
            };
            let out = PathBuf::from(VIGIL_DIR);
            let scan::Outcome { findings, warnings } = scan::run(
                &intel,
                &scan::Job {
                    path: &path,
                    intel_path: &ipath,
                    out_dir: &out,
                    use_clamav: !no_clamav,
                    clamav_db: clamav_db.as_deref(),
                },
            )?;
            if json {
                println!("{}", report::render_json(&findings, &warnings));
            } else {
                print!("{}", report::render_human(&findings, &warnings));
            }
            Ok(if findings.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Cmd::Ui {
            intel,
            port,
            no_open,
        } => {
            ui::serve(&intel, port, !no_open)?;
            Ok(ExitCode::SUCCESS)
        }
        #[cfg(target_os = "macos")]
        Cmd::App { intel } => {
            app::run(intel)?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Vigil.app's executable is this binary: when Finder (or `open`) starts it with no subcommand,
/// behave as `vigil app`. Elsewhere, and on other platforms, this is plain `Cli::parse()`.
fn parse_cli() -> Cli {
    #[cfg(target_os = "macos")]
    {
        let mut args: Vec<std::ffi::OsString> = std::env::args_os().collect();
        args.retain(|a| !a.to_string_lossy().starts_with("-psn_")); // old LaunchServices
        let in_bundle = std::env::current_exe()
            .is_ok_and(|p| p.to_string_lossy().contains(".app/Contents/MacOS/"));
        if in_bundle
            && args
                .get(1)
                .is_none_or(|a| a.to_string_lossy().starts_with("--intel"))
        {
            args.insert(1, "app".into());
        }
        Cli::parse_from(args)
    }
    #[cfg(not(target_os = "macos"))]
    Cli::parse()
}

fn main() -> ExitCode {
    match run(parse_cli()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}
