param([string]$JdkHome = $env:JAVA_HOME)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# Release gate: do not insert demo records or change the schema.
# Phase 5 includes one intentionally invalid POST, which must be rejected.
try {
    $health = Invoke-RestMethod -Uri 'http://127.0.0.1:8080/api/health' -TimeoutSec 10
    if ($health.status -ne 'RUNNING') { throw 'Backend is not RUNNING.' }
} catch {
    throw 'Start MySQL and VoidBackendApplication (Java 21) in IntelliJ, then rerun the release test.'
}

if ($JdkHome) {
    $javac = Join-Path $JdkHome 'bin\javac.exe'
    $java = Join-Path $JdkHome 'bin\java.exe'
    if (-not (Test-Path -LiteralPath $javac) -or -not (Test-Path -LiteralPath $java)) {
        throw 'JdkHome must point to an installed JDK directory, not its bin directory.'
    }
} else {
    $javac = (Get-Command javac.exe -ErrorAction Stop).Source
    $java = (Get-Command java.exe -ErrorAction Stop).Source
}

$out = Join-Path ([System.IO.Path]::GetTempPath()) ('VOID-release-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out | Out-Null
try {
    $core = @(Get-ChildItem -LiteralPath (Join-Path $root 'backend\src\main\java\com\voidsecurity\backend\detection') -Filter '*.java' -File | ForEach-Object { $_.FullName })
    $sources = $core + @(
        (Join-Path $PSScriptRoot 'DetectionBoundaryTest.java'),
        (Join-Path $PSScriptRoot 'BehavioralDetectorTest.java')
    )

    Write-Host '=== Java core regression ==='
    & $javac --release 21 -d $out @sources
    if ($LASTEXITCODE -ne 0) { throw 'Compilation failed.' }

    foreach ($class in @('DetectionBoundaryTest', 'BehavioralDetectorTest')) {
        & $java -cp $out $class
        if ($LASTEXITCODE -ne 0) { throw "Java regression failed: $class" }
    }

    foreach ($name in @('test-phase5.ps1', 'test-phase6.ps1', 'test-phase7.ps1')) {
        Write-Host "`n=== $name ==="
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $name)
        if ($LASTEXITCODE -ne 0) { throw "Smoke test failed: $name" }
    }

    Write-Host "`nRELEASE CHECKS PASSED (57 regression and smoke checks; no intentional persisted writes)."
} finally {
    Remove-Item -LiteralPath $out -Recurse -Force
}
