# One-command local setup and launch for Windows.
#   - creates .venv and installs requirements.txt
#   - downloads pinned Terraform and Conftest into .tools\ (SHA-256 verified, no admin needed)
#   - runs the offline demo (secure / insecure / insecure-change scenarios)
#   - opens the Streamlit dashboard at http://localhost:8501
# No AWS account or credentials are needed.
#
# Usage:  double-click run.bat   (or: powershell -ExecutionPolicy Bypass -File run.ps1 [-SkipDemo])
param([switch]$SkipDemo)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is very slow with the progress bar on PS 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$TerraformVersion = '1.17.2'
$ConftestVersion  = '0.71.1'

$Root  = $PSScriptRoot
$Tools = Join-Path $Root '.tools'
Set-Location $Root

function Write-Step($msg) { Write-Host "`n==> $msg" -ForegroundColor Cyan }

function Test-Python($exe, $extraArgs) {
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $exe @extraArgs -c "import sys; print(sys.version_info >= (3, 10))" 2>$null
        return ($LASTEXITCODE -eq 0 -and "$out".Trim() -eq 'True')
    } catch { return $false }
}

function Find-Python {
    if ((Get-Command py -ErrorAction SilentlyContinue) -and (Test-Python 'py' @('-3'))) { return @('py', '-3') }
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    # Skip the Microsoft Store stub in WindowsApps, which opens the Store instead of running
    if ($cmd -and $cmd.Source -notlike '*WindowsApps*' -and (Test-Python $cmd.Source @())) { return @($cmd.Source) }
    foreach ($v in '313', '312', '311', '310') {
        $p = Join-Path $env:LOCALAPPDATA "Programs\Python\Python$v\python.exe"
        if ((Test-Path $p) -and (Test-Python $p @())) { return @($p) }
    }
    return $null
}

# Retries transient GitHub CDN errors (e.g. HTTP 618) before giving up.
function Invoke-Download($uri, $outFile) {
    for ($n = 1; $n -le 5; $n++) {
        try {
            if ($outFile) { Invoke-WebRequest -UseBasicParsing -TimeoutSec 120 -Uri $uri -OutFile $outFile; return }
            return Invoke-WebRequest -UseBasicParsing -TimeoutSec 120 -Uri $uri
        } catch {
            if ($n -eq 5) { throw }
            Write-Host "    download failed (attempt $n/5), retrying: $uri" -ForegroundColor Yellow
            Start-Sleep -Seconds ($n * 3)
        }
    }
}

function Get-VerifiedZip($url, $sumsUrl, $fileName, $dest) {
    $zip  = Join-Path $env:TEMP $fileName
    Invoke-Download $url $zip
    $sums = (Invoke-Download $sumsUrl $null).Content
    if ($sums -is [byte[]]) { $sums = [Text.Encoding]::UTF8.GetString($sums) }
    $line = ($sums -split "`n") | Where-Object { $_ -match ("\s" + [regex]::Escape($fileName) + "\s*$") } | Select-Object -First 1
    if (-not $line) { throw "No checksum listed for $fileName" }
    $expected = ($line -split '\s+')[0].ToLower()
    $actual = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
    if ($expected -ne $actual) { Remove-Item $zip -Force; throw "Checksum mismatch for $fileName" }
    Expand-Archive -Path $zip -DestinationPath $dest -Force
    Remove-Item $zip -Force
    Write-Host "    $fileName downloaded, SHA-256 verified"
}

# ---------------------------------------------------------------- Python
Write-Step 'Checking Python 3.10+'
$py = @(Find-Python)   # @() keeps a one-item result as an array (PowerShell unrolls it on return)
if (-not $py[0]) {
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host '    Python not found. Installing Python 3.12 with winget (current user only)...'
        winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements
        $py = @(Find-Python)
    }
    if (-not $py[0]) {
        Write-Host '    Python 3.10+ is required. Install it from https://www.python.org/downloads/' -ForegroundColor Red
        Write-Host '    (tick "Add python.exe to PATH"), then run this script again.' -ForegroundColor Red
        exit 1
    }
}
Write-Host "    using: $($py -join ' ')"

# ---------------------------------------------------------------- venv + packages
$venvPy = Join-Path $Root '.venv\Scripts\python.exe'
if (-not (Test-Path $venvPy)) {
    Write-Step 'Creating virtual environment (.venv)'
    $pyExe = $py[0]; $pyArgs = @($py | Select-Object -Skip 1)
    & $pyExe @pyArgs -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw 'Could not create .venv' }
}
Write-Step 'Installing Python packages (first run takes a few minutes)'
& $venvPy -m pip install --disable-pip-version-check -q --upgrade pip
& $venvPy -m pip install --disable-pip-version-check -q -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'pip install failed' }

# ---------------------------------------------------------------- Terraform + Conftest
New-Item -ItemType Directory -Force $Tools | Out-Null
$tf = Join-Path $Tools 'terraform.exe'
if (-not (Test-Path $tf)) {
    Write-Step "Downloading Terraform $TerraformVersion"
    $f = "terraform_${TerraformVersion}_windows_amd64.zip"
    Get-VerifiedZip "https://releases.hashicorp.com/terraform/$TerraformVersion/$f" `
        "https://releases.hashicorp.com/terraform/$TerraformVersion/terraform_${TerraformVersion}_SHA256SUMS" $f $Tools
}
$ct = Join-Path $Tools 'conftest.exe'
if (-not (Test-Path $ct)) {
    Write-Step "Downloading Conftest $ConftestVersion"
    $f = "conftest_${ConftestVersion}_Windows_x86_64.zip"
    $base = "https://github.com/open-policy-agent/conftest/releases/download/v$ConftestVersion"
    Get-VerifiedZip "$base/$f" "$base/checksums.txt" $f $Tools
}
$env:DEVSECOPS_TERRAFORM = $tf
$env:DEVSECOPS_CONFTEST  = $ct
$env:PATH = "$Tools;$(Join-Path $Root '.venv\Scripts');$env:PATH"
$env:PYTHONIOENCODING = 'utf-8'

# ---------------------------------------------------------------- demo + dashboard
Write-Step 'Environment check'
& $venvPy -m devsecops doctor
if ($LASTEXITCODE -ne 0) { throw 'doctor reported missing requirements' }

if (-not $SkipDemo) {
    Write-Step 'Running the offline demo (3 scenarios, about 1-3 minutes)'
    & $venvPy -m devsecops demo
}

Write-Step 'Starting the dashboard at http://localhost:8501  (press Ctrl+C here to stop)'
Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', 'Start-Sleep 6; Start-Process http://localhost:8501'
& $venvPy -m streamlit run dashboard/app.py --server.headless true --browser.gatherUsageStats false
