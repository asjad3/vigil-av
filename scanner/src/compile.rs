//! Turns parsed intel into ClamAV database files plus JSON side files.
use crate::intel::Intel;
use anyhow::{Context, Result};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// ClamAV signature name for a Hashes row (`Vigil.` prefix added once).
pub fn sig_name(name: &str) -> String {
    if name.starts_with("Vigil.") {
        name.to_string()
    } else {
        format!("Vigil.{name}")
    }
}

/// `custom.hsb`: one `<sha256>:*:Vigil.<name>:73` line per unique hash.
pub fn render_hsb(intel: &Intel) -> String {
    let mut seen = HashSet::new();
    let mut out = String::new();
    for h in &intel.hashes {
        if seen.insert(h.sha256.as_str()) {
            out.push_str(&format!("{}:*:{}:73\n", h.sha256, sig_name(&h.name)));
        }
    }
    out
}

/// `custom.yar`: every YARA block, concatenated.
pub fn render_yar(intel: &Intel) -> String {
    intel
        .yara
        .iter()
        .map(|b| format!("{}\n", b.text.trim_end()))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn write(intel: &Intel, dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let w = |name: &str, body: String| -> Result<()> {
        fs::write(dir.join(name), body).with_context(|| format!("writing {name}"))
    };
    w("custom.hsb", render_hsb(intel))?;
    w("custom.yar", render_yar(intel))?;
    w(
        "packages.json",
        serde_json::to_string_pretty(&intel.packages)? + "\n",
    )?;
    w(
        "iocs.json",
        serde_json::to_string_pretty(&intel.domains)? + "\n",
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intel::parse;

    const SHA: &str = "315819cf20bc9f111d9e8cd88b3348c90f57c91e2a895bf6fcb26f6317c17680";

    fn intel(name: &str) -> Intel {
        let md = format!(
            "<!-- vigil:schema=1 -->\n## Hashes\n| sha256 | name | source | added | status |\n|---|---|---|---|---|\n\
| {SHA} | {name} | https://e.com | 2026-12-02 | verified |\n| {SHA} | Dup | https://e.com | 2026-12-02 | verified |\n\n\
## Packages\n| ecosystem | package | versions | advisory | source | added | status |\n|---|---|---|---|---|---|---|\n\
| npm | p | 1.0.0, 2.0.0 | A-1 | https://e.com | 2026-12-02 | verified |\n\n\
## YARA\n```yara\nrule A {{\n meta: source = \"https://e.com\" status = \"verified\"\n condition: true\n}}\n```\n\
```yara\nrule B {{\n meta: source = \"https://e.com\" status = \"verified\"\n condition: true\n}}\n```\n"
        );
        let (i, e) = parse(&md);
        assert!(e.is_empty(), "{e:?}");
        i
    }

    #[test]
    fn hsb_line_format_and_prefix() {
        let line = format!("{SHA}:*:Vigil.Trojan.Example:73\n");
        assert_eq!(render_hsb(&intel("Trojan.Example")), line);
        // Already-prefixed names are not double-prefixed; duplicate sha256 is emitted once.
        assert_eq!(render_hsb(&intel("Vigil.Trojan.Example")), line);
    }

    #[test]
    fn yar_concatenates_blocks_and_write_creates_all_files() {
        let i = intel("X");
        let yar = render_yar(&i);
        assert!(yar.contains("rule A") && yar.contains("rule B"));
        let dir = tempfile::tempdir().unwrap();
        write(&i, dir.path()).unwrap();
        for f in ["custom.hsb", "custom.yar", "packages.json", "iocs.json"] {
            assert!(dir.path().join(f).is_file(), "{f} missing");
        }
        let pk: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.path().join("packages.json")).unwrap())
                .unwrap();
        assert_eq!(pk[0]["package"], "p");
        assert_eq!(pk[0]["versions"], serde_json::json!(["1.0.0", "2.0.0"]));
        assert_eq!(pk[0]["status"], "verified");
    }
}
