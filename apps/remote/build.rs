fn main() {
    println!("cargo:rerun-if-changed=harbor.rc");
    println!("cargo:rerun-if-changed=harbor.manifest");
    println!("cargo:rerun-if-env-changed=HARBOR_HUB");
    #[cfg(windows)]
    {
        let _ = embed_resource::compile("harbor.rc", embed_resource::NONE).manifest_optional();
    }
}
