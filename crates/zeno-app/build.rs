fn main() {
    slint_build::compile("ui/main.slint").expect("Slint compilation failed");

    println!("cargo:rerun-if-changed=assets/icons/zeno.ico");
    println!("cargo:rerun-if-changed=assets/icons/app.rc");
    println!("cargo:rerun-if-env-changed=ZENO_EMBED_EXE");
    println!("cargo:rerun-if-changed=../../vendor/goodbyedpi.exe");
    println!("cargo:rerun-if-changed=../../vendor/WinDivert.dll");
    println!("cargo:rerun-if-changed=../../vendor/WinDivert64.sys");
    println!("cargo:rerun-if-changed=../../vendor/LICENSE-GoodbyeDPI.txt");
    println!("cargo:rerun-if-changed=../../vendor/LICENSE-WinDivert.txt");
    println!("cargo:rerun-if-changed=../../vendor/NOTICE.txt");

    let out_dir = std::env::var("OUT_DIR").expect("OUT_DIR");
    let out_path = std::path::Path::new(&out_dir);

    let embedded_dst = out_path.join("embedded_zeno.bin");
    if let Ok(src) = std::env::var("ZENO_EMBED_EXE")
        && !src.is_empty()
    {
        std::fs::copy(&src, &embedded_dst).expect("Failed to copy ZENO_EMBED_EXE");
    } else {
        std::fs::write(&embedded_dst, b"").expect("Failed to write empty embedded_zeno.bin");
    }

    let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR");
    let vendor_dir = std::path::Path::new(&manifest_dir)
        .join("..")
        .join("..")
        .join("vendor");
    for (src_name, dst_name) in [
        ("goodbyedpi.exe", "embedded_goodbyedpi_exe.bin"),
        ("WinDivert.dll", "embedded_windivert_dll.bin"),
        ("WinDivert64.sys", "embedded_windivert_sys.bin"),
        ("LICENSE-GoodbyeDPI.txt", "embedded_license_gdpi.txt"),
        ("LICENSE-WinDivert.txt", "embedded_license_wd.txt"),
        ("NOTICE.txt", "embedded_notice.txt"),
    ] {
        let src = vendor_dir.join(src_name);
        let dst = out_path.join(dst_name);
        if src.exists() {
            std::fs::copy(&src, &dst).expect("Failed to copy vendor file");
        } else {
            std::fs::write(&dst, b"").expect("Failed to write empty vendor placeholder");
        }
    }

    #[cfg(all(windows, target_env = "gnu"))]
    {
        let obj = format!("{out_dir}/zeno_icon.o");
        let status = std::process::Command::new("windres")
            .args(["assets/icons/app.rc", "-O", "coff", "-o", &obj])
            .status();
        if let Ok(s) = status
            && s.success()
        {
            println!("cargo:rustc-link-arg-bins={obj}");
        }
    }

    #[cfg(all(windows, target_env = "msvc"))]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icons/zeno.ico");
        res.set_manifest(
            r#"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="urn:schemas-microsoft-com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
"#,
        );
        if std::env::var("PROFILE").as_deref() == Ok("release")
            && std::env::var("CARGO_FEATURE_PREVIEW").is_err()
        {
            res.compile().unwrap_or_else(|e| {
                eprintln!("Warning: Failed to embed manifest: {e}");
            });
        }
    }
}
