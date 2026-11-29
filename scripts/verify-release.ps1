param(
    [Parameter(Mandatory=$true)][string]$Tag,
    [string]$Repo = "Schandelxd/Zeno",
    [string]$ExpectedSha256 = ""
)

$ErrorActionPreference = "Stop"
$url = "https://github.com/$Repo/releases/download/$Tag/Zeno-Setup.exe"
Write-Host "Checking $url ..."

$tmp = Join-Path $env:TEMP "zeno-setup-verify-check.exe"
$resp = Invoke-WebRequest -Uri $url -OutFile $tmp -PassThru -MaximumRedirection 5 -UseBasicParsing
if ($resp.StatusCode -ne 200) {
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue
    throw "Release URL failed: $url returned HTTP $($resp.StatusCode)"
}

$actualHash = (Get-FileHash $tmp -Algorithm SHA256).Hash
Remove-Item $tmp -Force -ErrorAction SilentlyContinue

if ($ExpectedSha256 -ne "" -and ($actualHash -ne $ExpectedSha256)) {
    throw "SHA-256 mismatch for ${url}: expected $ExpectedSha256, got $actualHash"
}

Write-Host "  OK: HTTP 200, SHA-256=$actualHash"
