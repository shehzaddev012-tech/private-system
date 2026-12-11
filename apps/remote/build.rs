fn main() {
    println!("cargo:rerun-if-changed=skybridge.rc");
    println!("cargo:rerun-if-changed=skybridge.manifest");
    println!("cargo:rerun-if-env-changed=HELM_HUB");

    #[cfg(windows)]
    {
        let _ = embed_resource::compile("skybridge.rc", embed_resource::NONE).manifest_optional();
    }
}
