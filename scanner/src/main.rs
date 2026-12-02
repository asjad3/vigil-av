mod clamav;
mod compile;
mod intel;
mod iocs;
mod packages;
mod report;

use anyhow::{bail, Context, Result};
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
        #[arg(long, default_value = "vulnerabilities.md")]
        intel: PathBuf,
    },
    /// Write custom.hsb, custom.yar, packages.json, iocs.json
    Compile {
        #[arg(long, default_value = "vulnerabilities.md")]
        intel: PathBuf,
        #[arg(long, default_value = ".vigil")]
        out: PathBuf,
    },
    /// Scan PATH: ClamAV (or sha256 fallback), npm packages, IOCs
    Scan {
        path: PathBuf,
        #[arg(long, default_value = "vulnerabilities.md")]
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
}

const VIGIL_DIR: &str = ".vigil";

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
            if !path.exists() {
                bail!("scan path {} does not exist", path.display());
            }
            let out = PathBuf::from(VIGIL_DIR);
            compile::write(&intel, &out)?;
            let skip: Vec<PathBuf> = fs::canonicalize(&out).into_iter().collect();
            let mut findings = Vec::new();
            let mut warnings = Vec::new();

            // Stage 1: ClamAV, or the sha256 fallback.
            let clamscan = if no_clamav {
                None
            } else {
                clamav::find_clamscan()
            };
            match clamscan {
                Some(bin) => {
                    let db = clamav::default_db(clamav_db.as_deref());
                    if db.is_none() {
                        warnings.push("no ClamAV default database found (run freshclam); using Vigil custom signatures only".to_string());
                    }
                    let exclude = ipath.file_name().map(|n| n.to_string_lossy().into_owned());
                    let dets = clamav::scan(&bin, &path, &out, db.as_deref(), exclude.as_deref())?;
                    findings.extend(clamav::to_findings(dets, &intel));
                }
                None => {
                    warnings.push(if no_clamav {
                        "ClamAV skipped (--no-clamav): using built-in sha256 matching; YARA rules not applied"
                    } else {
                        "clamscan not found: using built-in sha256 matching; YARA rules not applied"
                    }.to_string());
                    findings.extend(clamav::hash_fallback(&path, &intel.hashes, &skip));
                }
            }
            // Stages 2 and 3.
            findings.extend(packages::scan(&path, &intel.packages, &skip, &mut warnings));
            findings.extend(iocs::scan(
                &path,
                &intel.domains,
                &iocs::default_files(),
                &skip,
            ));

            let findings = report::normalize(findings);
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
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}
