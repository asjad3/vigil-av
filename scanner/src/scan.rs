//! The scan pipeline shared by `vigil scan` and `vigil ui`: ClamAV (or the sha256 fallback),
//! npm packages, then IOCs.
use crate::intel::Intel;
use crate::packages::{self, Skip};
use crate::report::{self, Finding};
use crate::{clamav, compile, iocs};
use anyhow::{bail, Result};
use std::fs;
use std::path::Path;

pub struct Job<'a> {
    pub path: &'a Path,
    /// The intel file; ClamAV skips it so the signatures it embeds are not flagged.
    pub intel_path: &'a Path,
    /// Where the compiled signatures are written (`.vigil`).
    pub out_dir: &'a Path,
    pub use_clamav: bool,
    pub clamav_db: Option<&'a Path>,
}

pub struct Outcome {
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
}

pub fn run(intel: &Intel, job: &Job) -> Result<Outcome> {
    let path = job.path;
    if !path.exists() {
        bail!("scan path {} does not exist", path.display());
    }
    let out = job.out_dir;
    compile::write(intel, out)?;
    let skip = Skip::canonical(fs::canonicalize(out).into_iter().collect());
    let mut findings = Vec::new();
    let mut warnings = Vec::new();

    // Stage 1: ClamAV, or the sha256 fallback.
    let clamscan = if job.use_clamav {
        clamav::find_clamscan()
    } else {
        None
    };
    match clamscan {
        Some(bin) => {
            let db = clamav::default_db(job.clamav_db);
            if db.is_none() {
                warnings.push("no ClamAV default database found (run freshclam); using Vigil custom signatures only".to_string());
            }
            let exclude = job
                .intel_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned());
            let dets = clamav::scan(
                &bin,
                &[path.to_path_buf()],
                out,
                db.as_deref(),
                exclude.as_deref(),
                &skip,
            )?;
            findings.extend(clamav::to_findings(dets, intel));
        }
        None => {
            warnings.push(if job.use_clamav {
                "clamscan not found: using built-in sha256 matching; YARA rules not applied"
            } else {
                "ClamAV skipped (--no-clamav): using built-in sha256 matching; YARA rules not applied"
            }.to_string());
            findings.extend(clamav::hash_fallback(path, &intel.hashes, &skip));
        }
    }
    // Stages 2 and 3.
    findings.extend(packages::scan(path, &intel.packages, &skip, &mut warnings));
    findings.extend(iocs::scan(
        path,
        &intel.domains,
        &iocs::default_files(),
        &skip,
    ));

    Ok(Outcome {
        findings: report::normalize(findings),
        warnings,
    })
}
