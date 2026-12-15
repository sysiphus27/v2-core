use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("proto");
    println!("cargo:rerun-if-changed={}", proto_root.display());

    let mut proto_files: Vec<PathBuf> = WalkDir::new(&proto_root)
        .into_iter()
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("proto"))
        .collect();
    proto_files.sort();

    for p in &proto_files {
        println!("cargo:rerun-if-changed={}", p.display());
    }

    // 100% Pure-Rust Protobuf compilation via `protox` (no C++ `protoc` binary required!)
    // Use `Compiler::encode_file_descriptor_set()` so custom `50000` protoext options
    // (`message_opt` / `field_opt`) are preserved natively in `FILE_DESCRIPTOR_SET`!
    let mut compiler = protox::Compiler::new([Path::new(&proto_root)])?;
    compiler.include_imports(true);
    compiler.include_source_info(false);
    compiler.open_files(&proto_files)?;

    let encoded_fds = compiler.encode_file_descriptor_set();
    let fds = compiler.file_descriptor_set();

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let descriptor_path = out_dir.join("v2ray_descriptor_set.bin");
    fs::write(&descriptor_path, &encoded_fds)?;

    let mut prost_config = prost_build::Config::new();
    prost_config.enable_type_names();
    prost_config.include_file("_includes.rs");

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_fds_with_config(prost_config, fds)?;

    Ok(())
}
