fn main() {
    slint_build::compile("ui/main.slint").expect("Slint compilation failed");

    // On MSVC builds, embed DPI-aware + longPathAware manifest without duplicate .rsrc conflicts.
    #[cfg(all(windows, target_env = "msvc"))]
    {
        let mut res = winresource::WindowsResource::new();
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
