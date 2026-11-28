param(
    [Parameter(Mandatory=$true)][string]$Tag,
    [string]$Repo = "Schandelxd/Zeno"
)

$ErrorActionPreference = "Stop"
$files = @("Zeno.exe", "WinDivert.dll", "WinDivert64.sys")

foreach ($f in $files) {
    $url = "https://github.com/$Repo/releases/download/$Tag/$f"
    Write-Host "Checking $url ..."
    $resp = Invoke-WebRequest -Uri $url -Method Head -MaximumRedirection 5 -UseBasicParsing
    if ($resp.StatusCode -ne 200) {
        throw "Manifest URL failed: $url returned HTTP $($resp.StatusCode)"
    }
    Write-Host "  OK: HTTP $($resp.StatusCode) ($($resp.Headers['Content-Length']) bytes)"
}
Write-Host "All manifest URLs returned HTTP 200."
