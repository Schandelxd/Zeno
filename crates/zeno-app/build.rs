fn main() {
    slint_build::compile("ui/main.slint").expect("Slint compilation failed");

    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_manifest(
            r#"
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#,
        );
        // Embed admin manifest only in release builds without the preview feature
        let is_release = std::env::var("PROFILE").as_deref() == Ok("release");
        if is_release && std::env::var("CARGO_FEATURE_PREVIEW").is_err() {
            res.compile().unwrap_or_else(|e| {
                eprintln!("Warning: Failed to embed manifest: {e}");
            });
        }
    }
}
