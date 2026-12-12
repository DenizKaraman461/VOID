# Optional source consolidation: use the backend's plain Java detection classes
# as the single source of truth for the legacy CLI and the backend.
# Refuses to touch src/ if it contains uncommitted changes. Compiles first.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Push-Location $root
$stage = $null
try {
    $changes = git status --porcelain -- src
    if ($LASTEXITCODE -ne 0) { throw 'Git status failed.' }
    if ($changes) { throw 'src/ has local changes; no CLI files were changed.' }
    $coreNames = @('LogEvent.java','ThreatAlert.java','ThreatDetector.java','CorrelationEngine.java','Severity.java')
    $cliNames = @('Main.java','LogMonitor.java','LogParser.java','LogSimulator.java')
    $coreDir = Join-Path $root 'backend/src/main/java/com/voidsecurity/backend/detection'
    foreach ($name in $coreNames) {
        git ls-files --error-unmatch -- "src/$name" | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path "src/$name") -or -not (Test-Path (Join-Path $coreDir $name))) {
            throw "Missing tracked original or backend core: $name. No CLI files were changed."
        }
    }
    $stage = Join-Path ([System.IO.Path]::GetTempPath()) ('void-core-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stage | Out-Null
    $encoding = New-Object System.Text.UTF8Encoding($false)
    foreach ($name in $cliNames) {
        $original = Get-Content -LiteralPath "src/$name" -Raw
        if ($name -ne 'LogSimulator.java') {
            if ($original -notmatch 'import com\.voidsecurity\.backend\.detection\.') {
                $original = "import com.voidsecurity.backend.detection.*;`r`n`r`n" + $original
            }
        }
        [System.IO.File]::WriteAllText((Join-Path $stage $name), $original, $encoding)
    }
    $compiler = Get-Command javac -ErrorAction Stop
    if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME 'bin/javac.exe'))) {
        $compilerPath = Join-Path $env:JAVA_HOME 'bin/javac.exe'
    } else { $compilerPath = $compiler.Source }
    $sources = @($cliNames | ForEach-Object { Join-Path $stage $_ }) + @($coreNames | ForEach-Object { Join-Path $coreDir $_ })
    $out = Join-Path $stage 'out'
    & $compilerPath --release 21 -d $out @sources
    if ($LASTEXITCODE -ne 0) { throw 'CLI compilation failed; no CLI files were changed.' }
    foreach ($name in @('Main.java','LogMonitor.java','LogParser.java')) {
        Copy-Item -LiteralPath (Join-Path $stage $name) -Destination "src/$name" -Force
    }
    foreach ($name in $coreNames) { Remove-Item -LiteralPath "src/$name" }
    Write-Host 'PASS: CLI compiled with the shared backend detection core.'
    Write-Host 'Three CLI files updated; five tracked duplicate source files removed locally.'
    Write-Host 'Git retains the old Phase 4 versions. Review git status before committing.'
} finally {
    if ($stage -and (Test-Path $stage)) { Remove-Item -LiteralPath $stage -Recurse -Force }
    Pop-Location
}
