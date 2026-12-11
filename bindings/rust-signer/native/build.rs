use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn run(program: &str, arguments: &[&str]) {
    let status = Command::new(program).args(arguments).status().unwrap();
    assert!(status.success(), "{program} failed with {status}");
}

fn utf8(path: &Path) -> &str {
    path.to_str().expect("build expects UTF-8 paths")
}

fn main() {
    let native = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let upstream = env::var_os("PQ_UPSTREAM")
        .map(PathBuf::from)
        .unwrap_or_else(|| native.join("../../.."))
        .canonicalize()
        .expect("set PQ_UPSTREAM to the pinned clever-pq checkout");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let cc = env::var("CC").unwrap_or_else(|_| "cc".into());
    let ar = env::var("AR").unwrap_or_else(|_| "ar".into());
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let tune = if arch == "aarch64" {
        "-mcpu=native"
    } else {
        "-march=native"
    };
    let native_object = out.join("clever.o");
    let headers = upstream.join("dist");
    let bindings = upstream.join("bindings/c");
    let core = headers.join("clever_pq.c");
    let signer = bindings.join("clever_pq_signer.c");
    let reference = native.join("reference.c");
    for path in [
        &core,
        &headers.join("clever_pq.h"),
        &signer,
        &bindings.join("clever_pq_signer.h"),
        &bindings.join("clever_pq_signer_jobs.h"),
        &reference,
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    for name in ["CC", "AR", "PQ_UPSTREAM", "PQ_CLEVER_OBJECT"] {
        println!("cargo:rerun-if-env-changed={name}");
    }

    if let Some(source) = env::var_os("PQ_CLEVER_OBJECT") {
        let source = PathBuf::from(source).canonicalize().unwrap();
        println!("cargo:rerun-if-changed={}", source.display());
        std::fs::copy(source, &native_object).unwrap();
    } else {
        run(
            &cc,
            &[
                "-O3",
                tune,
                "-w",
                "-std=gnu11",
                "-c",
                utf8(&core),
                "-o",
                utf8(&native_object),
            ],
        );
    }
    let mut objects = vec![native_object];
    let object = out.join("reference.o");
    run(
        &cc,
        &[
            "-O3",
            tune,
            "-std=gnu11",
            "-pthread",
            "-Wall",
            "-Wextra",
            "-I",
            utf8(&headers),
            "-I",
            utf8(&bindings),
            "-c",
            utf8(&reference),
            "-o",
            utf8(&object),
        ],
    );
    objects.push(object);
    let archive = out.join("libpq_experiment.a");
    let mut arguments = vec!["crs", utf8(&archive)];
    arguments.extend(objects.iter().map(|path| utf8(path)));
    run(&ar, &arguments);
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=pq_experiment");
    println!("cargo:rustc-link-lib=pthread");
}
