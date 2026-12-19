# Copyright (c) 2024-2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
# SPK build script for Windows PowerShell.
# See "Build Scripts" in docs/compilation.md for usage, flags, and pcap
# toolchain priority.
#
# Filename convention:
#   spk_<VERSION>p-<OS>-<ARCH>[.exe]   (pcap-capable build)
#   spk_<VERSION>-<OS>-<ARCH>[.exe]    (no pcap support)
param(
    [switch]$windows,
    [switch]$linux,
    [switch]$darwin,
    [switch]$amd64,
    [switch]$arm64,
    [switch]$all,
    [switch]$native,
    [switch]$nopcap,
    [switch]$test,
    [switch]$testall,
    [switch]$integration,
    [switch]$teste2e,
    # PowerShell matches parameter names case-insensitively, so -testSniffer
    # keeps working; every other flag is lower case.
    [switch]$testsniffer,
    [switch]$testsmoke,
    [switch]$testscripts,
    [switch]$coverage,
    [switch]$clean,
    [switch]$deb,
    [switch]$rpm,
    # Anything not matched above. build.sh rejects unknown flags; without
    # this PowerShell would silently ignore a typo and run a default build.
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)

# Show-Usage prints the same flag list as build.sh.
function Show-Usage {
    @"
Usage: build.ps1 [targets] [actions]

Targets:
  -windows -linux -darwin    select platform(s)
  -amd64 -arm64              select architecture(s)
  -all                       every platform and architecture
  -native                    this host's platform and architecture only
  -nopcap                    build Linux/macOS without pcap support

Actions:
  -test          unit tests + fuzz seed corpus (excluding sniffer)
  -integration   integration tests
  -teste2e       end-to-end tests (none in this project)
  -testsmoke     smoke tests
  -testscripts   the build scripts, against a copy of the tree
  -testsniffer   sniffer hardware tests (requires libpcap/Npcap)
  -testall       smoke, unit, fuzz seed corpus and sniffer tests
  -coverage      unit tests with an HTML coverage report
  -clean         remove build artifacts
  -deb -rpm      package linux builds (combine with -linux or -all)
"@ | Write-Host
}

if ($Rest) {
    Write-Host "Unknown argument: $($Rest -join ' ')"
    Write-Host ""
    Show-Usage
    exit 1
}

$Binary = "spk"

# Put back by the finally block at the end, whichever way the script ends.
$savedEnv = @{}
foreach ($name in "TEMP", "TMP", "GOOS", "GOARCH", "CGO_ENABLED", "CC", "CGO_CFLAGS", "CGO_LDFLAGS") {
    $savedEnv[$name] = [Environment]::GetEnvironmentVariable($name)
}
$TestTmp = ""

# Exit-TestTmp restores TEMP/TMP and removes the test temp folder, if any.
function Exit-TestTmp {
    if (-not $script:TestTmp) { return }
    $env:TEMP = $savedEnv["TEMP"]
    $env:TMP  = $savedEnv["TMP"]
    Remove-Item $script:TestTmp -Recurse -Force -ErrorAction SilentlyContinue
    $script:TestTmp = ""
}

# Work from the project's own folder, so git, go, build/ and -clean all act on
# this tree whatever folder the script is called from. The finally block at the
# end of the file puts the caller back, whichever way the script ends. The body
# is not indented, because a here-string has to close at the start of a line.
Push-Location -LiteralPath $PSScriptRoot
try {

# A cmdlet that fails ends the run, through the catch block at the end. What a
# native command writes to stderr does not; those are judged by exit code.
$ErrorActionPreference = "Continue"
$PSDefaultParameterValues = @{ "*:ErrorAction" = "Stop" }

# "dev" outside a git checkout, or without git.
$Commit = ""
try { $Commit = (git rev-parse --short HEAD 2>$null) } catch { $Commit = "" }
if (-not $Commit) { $Commit = "dev" }

# Read base version from version/version_base.txt (env VERSION overrides)
$VersionBaseFile = Join-Path $PSScriptRoot "version\version_base.txt"
if (Test-Path $VersionBaseFile) {
    $Version = (Get-Content $VersionBaseFile -ErrorAction SilentlyContinue | Select-Object -First 1) -replace '[^0-9.]', ''
}
if ($env:VERSION) { $Version = $env:VERSION }
if (-not $Version) { $Version = "1.0.0" }

# Auto-increment build number (or use BUILD_NUMBER env var to pin an exact value)
# When $env:BUILD_NUMBER is set, the file is NOT written -- callers manage versioning.
$BuildNumberFile = Join-Path $PSScriptRoot "version\build_number.txt"

# ConvertTo-BuildNumber keeps only the digits, and a value with none is 0, which
# is what build.sh does with the same input; "007" is 7 on both.
function ConvertTo-BuildNumber($text) {
    $digits = "$text" -replace '[^0-9]', ''
    if ($digits) { [int]$digits } else { 0 }
}

function Read-BuildNumber {
    ConvertTo-BuildNumber (Get-Content $BuildNumberFile -TotalCount 1 -ErrorAction SilentlyContinue)
}

$SkipBuildNumberBump = [bool]$env:BUILD_NUMBER
$BuildNumber = if ($SkipBuildNumberBump) { ConvertTo-BuildNumber $env:BUILD_NUMBER } else { Read-BuildNumber }

$Module = "github.com/secured-port-knock/spk/internal/app"
$FullVersion = "$Version.$BuildNumber"
$BuildDir = "build"

# Take-BuildNumber is called only once a build is actually going to happen.
# This build takes the number the file holds and leaves the next one behind:
# the convention build.sh, the release workflow and the sibling projects
# share. Taking the number the file was bumped TO instead would stamp this
# build one ahead of the release built from the same starting file.
#
# It is NOT called for -test, -clean and the other actions: those build
# nothing, and a run that produces no binary must not consume a version.
#
# On Windows a named system Mutex keeps concurrent builds from taking the same
# number. Elsewhere PowerShell only emulates it, so the same steps run without it.
function Take-BuildNumber {
    if ($SkipBuildNumberBump) { return }
    $mtx = $null
    if ($env:OS -eq "Windows_NT") {
        $mtx = New-Object System.Threading.Mutex($false, "Global\SPKBuildNumber")
    }
    try {
        if ($mtx) { $null = $mtx.WaitOne() }
        # Read again under the lock: another build may have taken a number since.
        $script:BuildNumber = Read-BuildNumber
        Set-Content $BuildNumberFile ($script:BuildNumber + 1)
    } finally {
        if ($mtx) {
            $mtx.ReleaseMutex()
            $mtx.Dispose()
        }
    }
}

Write-Host "SPK Build Script" -ForegroundColor Cyan
Write-Host "========================"
Write-Host "Version: $FullVersion"
Write-Host "Commit:  $Commit"

Write-Host ""

# -- Test helpers -----------------------------------------------------
#
# Suites run under a temp folder of their own, so a crashed test cannot leave
# files in the system temp directory. Exit-TestTmp, at the top, removes it.
function Enter-TestTmp {
    $path = Join-Path ([System.IO.Path]::GetTempPath()) "${Binary}_$([System.IO.Path]::GetRandomFileName())"
    New-Item -ItemType Directory -Path $path | Out-Null
    $script:TestTmp = $path
    $env:TEMP = $path
    $env:TMP  = $path
}

# Invoke-Suite <label> <scriptblock> -- run one suite, and end the script if it
# fails.
function Invoke-Suite($label, [scriptblock]$body) {
    Write-Host ""
    Write-Host "$label..." -ForegroundColor Cyan
    & $body
    if ($LASTEXITCODE -ne 0) {
        Write-Host "$label failed" -ForegroundColor Red
        exit 1
    }
}

# Invoke-Single <label> <scriptblock> -- an action that is one suite and no more.
function Invoke-Single($label, [scriptblock]$body) {
    Enter-TestTmp
    Invoke-Suite $label $body
    Write-Host ""
    Write-Host "$label passed." -ForegroundColor Green
    exit 0
}

# No-Suite: this project has no such suite. The flag is accepted so the same
# commands work across every project; it reports and succeeds.
function No-Suite($name) {
    Write-Host "No $name tests in this project."
    exit 0
}

if ($teste2e) { No-Suite "end-to-end" }

if ($test) {
    Write-Host "Sniffer tests are not included -- use -testsniffer for those."
    $packages = & go list -buildvcs=false ./... | Where-Object { $_ -notlike '*/sniffer' }
    Enter-TestTmp
    Invoke-Suite "[1/2] Unit tests" { go test -buildvcs=false -count=1 $packages }
    Invoke-Suite "[2/2] Fuzz seed corpus" { go test -buildvcs=false -count=1 -run '^Fuzz' $packages }
    Write-Host ""
    Write-Host "All tests passed." -ForegroundColor Green
    exit 0
}

if ($integration) { Invoke-Single "Integration tests" { go test -buildvcs=false -count=1 -timeout 300s ./tests/integration/ } }
if ($testsmoke) { Invoke-Single "Smoke tests" { go test -buildvcs=false -count=1 -timeout 300s -tags testsmoke ./tests/smoke/ } }

if ($testscripts) {
    # No temp folder here: the suite controls TEMP itself so it can check that
    # the generated nfpm config does not outlive a run.
    Invoke-Suite "Build script tests" { go test -tags scripts -count=1 -timeout 900s ./tests/scripts/ }
    Write-Host ""
    Write-Host "Build script tests passed." -ForegroundColor Green
    exit 0
}

if ($testall) {
    Write-Host "Running all tests (smoke, unit+integration, fuzz, sniffer)..." -ForegroundColor Green
    Write-Host ""
    Enter-TestTmp
    $failed = $false
    try {
        # Phase 1: smoke tests (requires SPK binary subprocess)
        Write-Host "[1/4] Smoke tests..." -ForegroundColor Cyan
        go test -buildvcs=false -count=1 -timeout 300s -tags testsmoke ./tests/smoke/
        if ($LASTEXITCODE -ne 0) { throw "Smoke tests failed" }

        # Phase 2: unit + integration tests (pure Go, no binary or hardware needed)
        Write-Host ""
        Write-Host "[2/4] Unit + integration tests..." -ForegroundColor Cyan
        $unitPkgs = & go list -buildvcs=false ./... | Where-Object { $_ -notlike '*/sniffer' }
        go test -buildvcs=false -count=1 $unitPkgs
        if ($LASTEXITCODE -ne 0) { throw "Unit + integration tests failed" }

        # Phase 3: fuzz seed corpus
        Write-Host ""
        Write-Host "[3/4] Fuzz seed corpus..." -ForegroundColor Cyan
        go test -buildvcs=false -count=1 -run "^Fuzz" $unitPkgs
        if ($LASTEXITCODE -ne 0) { throw "Fuzz seed corpus tests failed" }

        # Phase 4: sniffer hardware tests (Npcap or WinDivert or both)
        Write-Host ""
        Write-Host "[4/4] Sniffer hardware tests..." -ForegroundColor Cyan
        $sys32 = "$env:SystemRoot\System32"
        $npcapInstalled = (Test-Path "$sys32\Npcap\wpcap.dll") -or (Test-Path "$sys32\wpcap.dll")
        $windivertInstalled = (Test-Path "$sys32\WinDivert.dll") -or (Test-Path "$sys32\WinDivert64.sys")
        if (-not $npcapInstalled -and -not $windivertInstalled) {
            Write-Host "  INFO: Neither Npcap nor WinDivert found -- skipping sniffer hardware tests." -ForegroundColor Yellow
            Write-Host "  Install Npcap:     winget install Npcap.Npcap" -ForegroundColor Yellow
            Write-Host "  Install WinDivert: https://reqrypt.org/windivert.html" -ForegroundColor Yellow
        } else {
            if ($npcapInstalled)     { Write-Host "  Npcap found."     -ForegroundColor Green }
            if ($windivertInstalled) { Write-Host "  WinDivert found." -ForegroundColor Green }
            $runFilter = "TestSniffer"
            if ($npcapInstalled)     { $runFilter += "|TestPcap" }
            if ($windivertInstalled) { $runFilter += "|TestWinDivert" }
            $snifferBin = Join-Path $TestTmp "spk_sniffer_test.exe"
            go test -buildvcs=false -c -o $snifferBin ./internal/sniffer/
            if ($LASTEXITCODE -ne 0) { throw "Sniffer test binary failed to compile" }
            go test -buildvcs=false -count=1 -timeout 120s ./internal/sniffer/ -run $runFilter
            if ($LASTEXITCODE -ne 0) { throw "Sniffer tests failed" }
        }
    } catch {
        $failed = $true
        Write-Host ""
        Write-Host "ERROR: $_" -ForegroundColor Red
    } finally {
        Exit-TestTmp
    }
    if ($failed) { exit 1 }
    Write-Host ""
    Write-Host "All tests passed." -ForegroundColor Green
    exit 0
}

if ($testsniffer) {
    Write-Host "Running sniffer hardware tests on Windows..." -ForegroundColor Green
    Write-Host ""

    $sys32 = "$env:SystemRoot\System32"
    $npcapInstalled = (Test-Path "$sys32\Npcap\wpcap.dll") -or (Test-Path "$sys32\wpcap.dll")
    $windivertInstalled = (Test-Path "$sys32\WinDivert.dll") -or (Test-Path "$sys32\WinDivert64.sys")

    if (-not $npcapInstalled -and -not $windivertInstalled) {
        Write-Host "ERROR: Neither Npcap nor WinDivert found." -ForegroundColor Red
        Write-Host "  Install Npcap:     winget install Npcap.Npcap" -ForegroundColor Yellow
        Write-Host "  Install WinDivert: https://reqrypt.org/windivert.html" -ForegroundColor Yellow
        exit 1
    }
    if ($npcapInstalled)     { Write-Host "Npcap found."     -ForegroundColor Green }
    if ($windivertInstalled) { Write-Host "WinDivert found." -ForegroundColor Green }
    Write-Host ""

    $runFilter = "TestSniffer"
    if ($npcapInstalled)     { $runFilter += "|TestPcap" }
    if ($windivertInstalled) { $runFilter += "|TestWinDivert" }

    Enter-TestTmp
    $snifferFailed = $false
    try {
        # Build the sniffer test binary first (verifies it compiles)
        Write-Host "Building sniffer test binary..." -ForegroundColor Cyan
        $snifferBin = Join-Path $TestTmp "spk_sniffer_test.exe"
        go test -buildvcs=false -c -o $snifferBin ./internal/sniffer/
        if ($LASTEXITCODE -ne 0) {
            Write-Host "ERROR: sniffer test binary failed to compile." -ForegroundColor Red
            $snifferFailed = $true
        } else {
            Write-Host "Sniffer test binary compiled successfully." -ForegroundColor Green
            Write-Host ""

            # Run the Windows-specific sniffer tests
            go test -buildvcs=false -count=1 -timeout 120s ./internal/sniffer/ -run $runFilter
            if ($LASTEXITCODE -ne 0) {
                Write-Host "ERROR: Sniffer tests failed." -ForegroundColor Red
                $snifferFailed = $true
            }
        }
    } finally {
        Exit-TestTmp
    }
    if ($snifferFailed) { exit 1 }
    exit 0
}

if ($coverage) {
    Write-Host "Sniffer tests are not included -- use -testsniffer for those."
    $packages = & go list -buildvcs=false ./... | Where-Object { $_ -notlike '*/sniffer' }
    # Quoted, because Windows PowerShell splits a bare -name=file.ext at the dot.
    Enter-TestTmp
    Invoke-Suite "Tests with coverage" { go test -buildvcs=false $packages "-coverprofile=coverage.out" }
    Invoke-Suite "Coverage report" { go tool cover "-html=coverage.out" -o coverage.html }
    Write-Host "Coverage report: coverage.html" -ForegroundColor Green
    exit 0
}

if ($clean) {
    Write-Host "Cleaning..." -ForegroundColor Yellow
    # The same names build.sh removes. "$Binary*" would also take unrelated files
    # that only start with the project name.
    Get-ChildItem -Path . -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $Binary -or $_.Name -eq "$Binary.exe" -or $_.Name -like "${Binary}_*" } |
        Remove-Item -Force
    Remove-Item $BuildDir -Recurse -ErrorAction SilentlyContinue
    Remove-Item coverage.out -ErrorAction SilentlyContinue
    Remove-Item coverage.html -ErrorAction SilentlyContinue
    Write-Host "Clean complete."
    exit 0
}

# Determine platforms to build
$osExplicit   = $windows.IsPresent -or $linux.IsPresent -or $darwin.IsPresent
$archExplicit = $amd64.IsPresent -or $arm64.IsPresent

if ($native) {
    # -native: this host only, whatever it is.
    $hostOS = (go env GOOS)
    $hostArch = (go env GOARCH)
    if ($hostOS -notin @("windows", "linux", "darwin")) {
        Write-Host "Unsupported host platform: $hostOS" -ForegroundColor Red
        exit 1
    }
    if ($hostArch -notin @("amd64", "arm64")) {
        Write-Host "Unsupported host architecture: $hostArch" -ForegroundColor Red
        exit 1
    }
    $selectedOS = @($hostOS)
    $selectedArch = @($hostArch)
} elseif ($all) {
    $selectedOS = @("windows", "linux", "darwin")
    $selectedArch = @("amd64", "arm64")
} elseif ($osExplicit) {
    $selectedOS = @()
    if ($windows.IsPresent) { $selectedOS += "windows" }
    if ($linux.IsPresent)   { $selectedOS += "linux" }
    if ($darwin.IsPresent)  { $selectedOS += "darwin" }
    $selectedArch = @()
    if ($amd64.IsPresent) { $selectedArch += "amd64" }
    if ($arm64.IsPresent) { $selectedArch += "arm64" }
    # A platform with no architecture means every architecture.
    if (-not $archExplicit) { $selectedArch = @("amd64", "arm64") }
} elseif ($archExplicit) {
    # An architecture with no platform means every platform.
    $selectedOS = @("windows", "linux", "darwin")
    $selectedArch = @()
    if ($amd64.IsPresent) { $selectedArch += "amd64" }
    if ($arm64.IsPresent) { $selectedArch += "arm64" }
} else {
    # Default: windows+linux, amd64 only
    $selectedOS = @("windows", "linux")
    $selectedArch = @("amd64")
}

$extMap = @{ "windows" = ".exe"; "linux" = ""; "darwin" = "" }

$platforms = @()
foreach ($os in $selectedOS) {
    foreach ($arch in $selectedArch) {
        $platforms += @{ GOOS = $os; GOARCH = $arch; Ext = $extMap[$os]; Dir = $os }
    }
}

# A build is definitely happening now, so take the build number and leave the
# next one in the file.
Take-BuildNumber
$FullVersion = "$Version.$BuildNumber"
$LDFlags = "-X ${Module}.version=$Version -X ${Module}.commit=$Commit -X ${Module}.buildNumber=$BuildNumber -s -w"

# Wipe build directory
if (Test-Path $BuildDir) {
    Remove-Item $BuildDir -Recurse -Force
}

Write-Host "Building $($platforms.Count) target(s)..." -ForegroundColor Green

# Find-Nfpm returns the nfpm executable: the one on PATH, or the one go install
# leaves in GOBIN (GOPATH\bin by default), which is not always on PATH.
function Find-Nfpm {
    $cmd = Get-Command nfpm -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $gobin = (go env GOBIN)
    if (-not $gobin) { $gobin = Join-Path (go env GOPATH) "bin" }
    foreach ($name in "nfpm.exe", "nfpm") {
        $cand = Join-Path $gobin $name
        if (Test-Path $cand) { return $cand }
    }
    return $null
}

# Zig (needed only for cross-compiling Linux/Darwin with pcap)
$ZigAvailable = $false
$ZigPath = Get-Command zig -ErrorAction SilentlyContinue
if ($ZigPath) {
    $ZigAvailable = $true
    Write-Host "Zig:     found ($($ZigPath.Source))" -ForegroundColor Green
} else {
    Write-Host "Zig:     not found (Linux/Darwin cross-builds will not include pcap)" -ForegroundColor Yellow
}

# GCC (native fallback for Linux/Darwin)
$gccNative = Get-Command gcc -ErrorAction SilentlyContinue

# nfpm is needed only for -deb / -rpm packaging
if ($deb -or $rpm) {
    $NfpmPath = Find-Nfpm
    if ($NfpmPath) {
        Write-Host "nfpm: found ($NfpmPath)" -ForegroundColor Green
    } else {
        Write-Host "nfpm: not found -- auto-installing..." -ForegroundColor Yellow
        # The install's own output is kept, so a failure says why.
        go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest
        if ($LASTEXITCODE -ne 0) {
            Write-Host "ERROR: nfpm auto-install failed" -ForegroundColor Red
            Write-Host "  Install manually: go install github.com/goreleaser/nfpm/v2/cmd/nfpm@latest" -ForegroundColor Yellow
            exit 1
        }
        $NfpmPath = Find-Nfpm
        if (-not $NfpmPath) {
            Write-Host "ERROR: nfpm was installed but cannot be found in GOBIN or on PATH" -ForegroundColor Red
            exit 1
        }
        Write-Host "nfpm: installed ($NfpmPath)" -ForegroundColor Green
    }
}
Write-Host ""

# Zig target triple map
$zigTargetMap = @{
    "linux/amd64"   = "x86_64-linux-gnu"
    "linux/arm64"   = "aarch64-linux-gnu"
    "windows/amd64" = "x86_64-windows-gnu"
    "windows/arm64" = "aarch64-windows-gnu"
    "darwin/amd64"  = "x86_64-macos"
    "darwin/arm64"  = "aarch64-macos"
}

# Detect host OS/arch
$hostGOOS = (go env GOOS 2>$null)
if (-not $hostGOOS) { $hostGOOS = "windows" }
$hostGOARCH = (go env GOARCH 2>$null)
if (-not $hostGOARCH) { $hostGOARCH = "amd64" }

# Linux binaries built by this run, for packaging.
$LinuxBuilt = @()

# -- Build function ---------------------------------------------------
function Build-Target($p, [bool]$pcap, [string]$ccOverride) {
    $versionSuffix = if ($pcap) { "${FullVersion}p" } else { "$FullVersion" }
    $outDir = "$BuildDir/$($p.Dir)"
    if (-not (Test-Path $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }
    $output = "$outDir/${Binary}_${versionSuffix}-$($p.GOOS)-$($p.GOARCH)$($p.Ext)"
    $env:GOOS = $p.GOOS
    $env:GOARCH = $p.GOARCH

    if ($pcap) {
        if ($p.GOOS -eq "windows") {
            # Windows pcap: pure Go, no CGO needed
            $env:CGO_ENABLED = "0"
            Remove-Item Env:\CC -ErrorAction SilentlyContinue
        } else {
            # Linux/Darwin pcap: CGO for dlfcn.h only (no pcap headers needed)
            $env:CGO_ENABLED = "1"
            $env:CC = $ccOverride
        }
        Remove-Item Env:\CGO_CFLAGS -ErrorAction SilentlyContinue
        Remove-Item Env:\CGO_LDFLAGS -ErrorAction SilentlyContinue
        Write-Host "  Building $output... (pcap)" -ForegroundColor Green
    } else {
        $env:CGO_ENABLED = "0"
        Remove-Item Env:\CC -ErrorAction SilentlyContinue
        Remove-Item Env:\CGO_CFLAGS -ErrorAction SilentlyContinue
        Remove-Item Env:\CGO_LDFLAGS -ErrorAction SilentlyContinue
        Write-Host "  Building $output..."
    }

    $buildArgs = @("build", "-buildvcs=false", "-trimpath", "-ldflags", $LDFlags, "-o", $output, "./")

    & go @buildArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Host "    FAILED: $output" -ForegroundColor Red
        Remove-Item $output -ErrorAction SilentlyContinue
        if ($pcap) {
            Write-Host "ERROR: pcap build failed for $($p.GOOS)/$($p.GOARCH)" -ForegroundColor Red
        }
        # A compile error ends the run, as it does in build.sh. A partial build
        # that went on to report "Build complete" would be shipped as if whole.
        exit 1
    }

    $built = Get-Item $output
    Write-Host "    -> $($built.Length) bytes"
    if ($p.GOOS -eq "linux") {
        $script:LinuxBuilt += @{ Path = $built.FullName; Arch = $p.GOARCH }
    }
}

# -- nfpm packaging function -------------------------------------------
function Package-Nfpm([string]$binaryPath, [string]$goarch, [string]$format) {
    # Map Go arch to deb/rpm arch names
    $archMap = @{
        "amd64" = if ($format -eq "deb") { "amd64" } else { "x86_64" }
        "arm64" = if ($format -eq "deb") { "arm64" } else { "aarch64" }
    }
    $pkgArch = $archMap[$goarch]
    if (-not $pkgArch) { $pkgArch = $goarch }

    $outDir = Split-Path $binaryPath
    # Use the full filename (not GetFileNameWithoutExtension -- that strips the arch
    # segment since versioned names like spk_1.0.0.60p-linux-amd64 have a 'dotted' path).
    $binName = (Get-Item $binaryPath).Name
    $pkgFile = "$outDir/${binName}.${format}"

    # Generate nfpm config in a temp file
    $nfpmYaml = @"
name: $Binary
arch: $pkgArch
version: $FullVersion
maintainer: "Jack L. (Cpt-JackL) <https://jack-l.com>"
description: "Secured Port Knock - SPA port knocking with ML-KEM post-quantum cryptography"
homepage: "https://github.com/secured-port-knock/spk"
license: MIT
contents:
  - src: $($binaryPath.Replace('\', '/'))
    dst: /usr/bin/$Binary
    file_info:
      mode: 0755
"@

    # GetTempPath has a fallback for when TEMP is not set; $env:TEMP has none.
    $tmpYaml = Join-Path ([System.IO.Path]::GetTempPath()) "nfpm_$(Get-Random).yaml"
    Set-Content -Path $tmpYaml -Value $nfpmYaml -Encoding UTF8

    Write-Host "  Packaging $pkgFile..."
    & $NfpmPath pkg --config $tmpYaml --packager $format --target $pkgFile
    $exitCode = $LASTEXITCODE
    Remove-Item $tmpYaml -ErrorAction SilentlyContinue

    if ($exitCode -ne 0) {
        Write-Host "    FAILED: $pkgFile" -ForegroundColor Red
        exit 1
    }
    $size = (Get-Item $pkgFile).Length
    Write-Host "    -> $size bytes"
}

# -- Main build loop --------------------------------------------------
foreach ($p in $platforms) {
    $isNative = ($p.GOOS -eq $hostGOOS) -and ($p.GOARCH -eq $hostGOARCH)
    $crossKey = "$($p.GOOS)/$($p.GOARCH)"

    if ($p.GOOS -eq "windows") {
        # Windows: always pcap (pure Go, CGO_ENABLED=0)
        Build-Target $p $true ""
    } elseif ($nopcap) {
        # -nopcap: build Linux/Darwin without pcap (CGO_ENABLED=0)
        Build-Target $p $false ""
    } elseif ($p.GOOS -eq "darwin") {
        # zig 0.13 Mach-O linker rejects -Wl,-x which Go injects for all CGO darwin builds.
        # Only a native Apple clang can link darwin CGO binaries correctly.
        # Use native gcc/clang only when host IS darwin AND arch matches; no-pcap otherwise.
        if ($isNative -and $gccNative) {
            Build-Target $p $true "gcc"
        } else {
            Write-Host "    (darwin pcap requires native Apple clang for exact host arch; using no-pcap)" -ForegroundColor Yellow
            Build-Target $p $false ""
        }
    } elseif ($ZigAvailable) {
        # Cross-build with zig: CGO for dlfcn.h (linux targets only; darwin handled above)
        $zigTarget = $zigTargetMap[$crossKey]
        if ($zigTarget) {
            $zigCC = "zig cc -target $zigTarget"
            Build-Target $p $true $zigCC
        } else {
            Build-Target $p $false ""
        }
    } elseif ($isNative -and $gccNative) {
        # Native build with gcc/clang
        Build-Target $p $true "gcc"
    } else {
        # No C compiler available
        if (-not $isNative) {
            Write-Host "    (cross build without zig -- no pcap)" -ForegroundColor Yellow
        } else {
            Write-Host "    (no C compiler found -- no pcap)" -ForegroundColor Yellow
        }
        Build-Target $p $false ""
    }
}

if ($deb -or $rpm) {
    Write-Host ""
    Write-Host "Packaging Linux binaries..."

    foreach ($bin in $LinuxBuilt) {
        if ($deb) { Package-Nfpm $bin.Path $bin.Arch "deb" }
        if ($rpm) { Package-Nfpm $bin.Path $bin.Arch "rpm" }
    }
}

Write-Host ""
Write-Host "Build complete. Output in $BuildDir/" -ForegroundColor Green
Get-ChildItem $BuildDir -Recurse -File | ForEach-Object {
    Write-Host "  $($_.FullName.Replace((Get-Location).Path + '\', ''))"
}
} catch {
    # Without this an unexpected error would end the script with exit code 0,
    # and a build that stopped half way would pass for a good one.
    Write-Host "ERROR: $_" -ForegroundColor Red
    Write-Host $_.InvocationInfo.PositionMessage
    exit 1
} finally {
    Exit-TestTmp
    foreach ($name in $savedEnv.Keys) {
        Remove-Item "Env:\$name" -ErrorAction SilentlyContinue
        if ($null -ne $savedEnv[$name]) { Set-Item "Env:\$name" $savedEnv[$name] }
    }
    Pop-Location
}
