fn main() {
    #[cfg(target_os = "macos")]
    {
        // Note: checking CARGO_CFG_TARGET_OS handles cross-compilation correctly.
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        build_macos_toast_bridge();
    }

    tauri_build::build()
}

#[cfg(target_os = "macos")]
fn build_macos_toast_bridge() {
    println!("cargo:rerun-if-changed=native/macos_toast.m");
    cc::Build::new()
        .file("native/macos_toast.m")
        .flag("-fobjc-arc")
        .compile("ssh_mcp_macos_toast");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=UserNotifications");
}

#[cfg(not(target_os = "macos"))]
fn build_macos_toast_bridge() {}
