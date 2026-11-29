use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=VELOX_EBPF_PATH");

    let ebpf_path = match env::var("VELOX_EBPF_PATH") {
        Ok(p) if !p.is_empty() => PathBuf::from(p),
        _ => {
            let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
            manifest_dir
                .join("../velox-ebpf/target/bpfel-unknown-none/release/velox-ebpf")
        }
    };

    println!("cargo:rerun-if-changed={}", ebpf_path.display());
    println!(
        "cargo:rustc-env=VELOX_EBPF_EMBED_PATH={}",
        ebpf_path.display()
    );
}
