// The UI is embedded with include_dir, which cargo does not track on stable. Rebuild when
// anything under ui/ changes, including files added later.
fn main() {
    println!("cargo:rerun-if-changed=ui");
}
