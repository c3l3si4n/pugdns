use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const BPF_SOURCE: &str = "src/bpf/selective_dns_xdp.c";
const BPF_OBJECT: &str = "selective_dns_xdp.o";

fn main() {
    println!("cargo:rerun-if-changed={BPF_SOURCE}");

    let out_dir = env::var_os("OUT_DIR")
        .map(PathBuf::from)
        .expect("Cargo must set OUT_DIR for build scripts");
    let target = bpf_target();
    let output_path = out_dir.join(BPF_OBJECT);

    compile_bpf_object(Path::new(BPF_SOURCE), &output_path, target);
}

fn bpf_target() -> &'static str {
    match env::var("CARGO_CFG_TARGET_ENDIAN").as_deref() {
        Ok("big") => "bpfeb",
        _ => "bpfel",
    }
}

fn compile_bpf_object(source_path: &Path, output_path: &Path, target: &str) {
    let clang = env::var_os("CLANG")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("clang"));
    let mut command = Command::new(&clang);
    command.args([
        "-O2",
        "-g",
        "-target",
        target,
        "-c",
        source_path
            .to_str()
            .expect("BPF source path must be valid UTF-8"),
        "-o",
        output_path
            .to_str()
            .expect("BPF output path must be valid UTF-8"),
    ]);
    for include_dir in linux_multiarch_include_dirs() {
        if include_dir.exists() {
            command.arg("-I").arg(include_dir);
        }
    }

    let status = command
        .status()
        .unwrap_or_else(|source| {
            panic!(
                "failed to execute {} while compiling {}: {source}",
                clang.display(),
                source_path.display()
            )
        });

    if !status.success() {
        panic!(
            "{} failed while compiling {} to {}",
            clang.display(),
            source_path.display(),
            output_path.display()
        );
    }
}

fn linux_multiarch_include_dirs() -> Vec<PathBuf> {
    [
        "/usr/include/x86_64-linux-gnu",
        "/usr/include/aarch64-linux-gnu",
        "/usr/include/arm-linux-gnueabihf",
        "/usr/include/i386-linux-gnu",
        "/usr/include/riscv64-linux-gnu",
        "/usr/include/powerpc64le-linux-gnu",
        "/usr/include/s390x-linux-gnu",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}
