fn main() {
    println!("cargo:rerun-if-changed=harbor.rc");
    println!("cargo:rerun-if-changed=harbor.manifest");
    println!("cargo:rerun-if-env-changed=HELM_HUB");
    println!("cargo:rerun-if-env-changed=HELM_VCAM_DLL");

    // The virtual-camera DLL is built separately (`cargo build -p helm-vcam --release`) and
    // embedded when HELM_VCAM_DLL points at it; otherwise the camera is left out.
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let embedded = out.join("helm_vcam.dll");
    match std::env::var_os("HELM_VCAM_DLL") {
        Some(path) => {
            println!(
                "cargo:rerun-if-changed={}",
                std::path::Path::new(&path).display()
            );
            std::fs::copy(&path, &embedded).expect("HELM_VCAM_DLL must point at helm_vcam.dll");
        }
        None => std::fs::write(&embedded, []).expect("write placeholder"),
    }

    #[cfg(windows)]
    {
        let _ = embed_resource::compile("harbor.rc", embed_resource::NONE).manifest_optional();
    }
}
