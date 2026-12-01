$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoDir = Split-Path -Parent $ScriptDir
$Cli = Join-Path $RepoDir ".venv\Scripts\msp-snap.exe"
if (-not (Test-Path $Cli)) {
    $Cli = "msp-snap"
}

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("msp-snap-demo-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null

try {
    Write-Host "Running msp-snap demo in $WorkDir..."
    & $Cli capture `
        --redact-ips `
        --hosts example.com `
        --out (Join-Path $WorkDir "snap.json") `
        --md (Join-Path $WorkDir "ticket.md") `
        --html (Join-Path $WorkDir "report.html")

    Write-Host ""
    Write-Host "Generated files in ${WorkDir}:"
    Get-ChildItem $WorkDir | Format-Table Name, Length
} finally {
    Remove-Item -Path $WorkDir -Recurse -Force -ErrorAction SilentlyContinue
}
