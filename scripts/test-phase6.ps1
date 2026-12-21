param([string]$BaseUrl = "http://127.0.0.1:8080")

$ErrorActionPreference = 'Stop'
$base = $BaseUrl.TrimEnd('/')
$passed = 0

function Assert-Check([bool]$Condition, [string]$Name) {
    if (-not $Condition) { throw "FAIL: $Name" }
    Write-Host "PASS: $Name"
    $script:passed++
}

$html = Invoke-WebRequest -UseBasicParsing -Uri "$base/" -TimeoutSec 10
Assert-Check ($html.StatusCode -eq 200 -and $html.Content -match 'id="total-events"' -and $html.Content -match 'id="alert-rows"' -and $html.Content -match 'id="event-rows"') "Dashboard HTML"
$css = Invoke-WebRequest -UseBasicParsing -Uri "$base/dashboard.css" -TimeoutSec 10
Assert-Check ($css.StatusCode -eq 200 -and $css.Content -match '\.metrics') "Dashboard stylesheet"
$js = Invoke-WebRequest -UseBasicParsing -Uri "$base/dashboard.js" -TimeoutSec 10
Assert-Check ($js.StatusCode -eq 200 -and $js.Content -match '/api/dashboard/stats') "Dashboard JavaScript"
$health = Invoke-RestMethod -Uri "$base/api/health" -TimeoutSec 10
Assert-Check ($health.status -eq 'RUNNING') "Backend health"
$stats = Invoke-RestMethod -Uri "$base/api/dashboard/stats" -TimeoutSec 10
Assert-Check ($null -ne $stats.totalEvents -and $null -ne $stats.successfulLogins -and $null -ne $stats.failedLogins -and $null -ne $stats.totalAlerts -and $null -ne $stats.alertsBySeverity -and $null -ne $stats.alertsByType) "Dashboard statistics contract"
$alerts = @(Invoke-RestMethod -Uri "$base/api/alerts?limit=50&severity=HIGH" -TimeoutSec 10 | ForEach-Object { $_ })
$events = @(Invoke-RestMethod -Uri "$base/api/events?limit=50&type=LOGIN_FAILED" -TimeoutSec 10 | ForEach-Object { $_ })
# PowerShell versions can emit a JSON array as one pipeline object.
$alerts = @($alerts | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
$events = @($events | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
Assert-Check ($alerts.Count -le 50 -and @($alerts | Where-Object { $_.severity -ne 'HIGH' }).Count -eq 0) "Alert filter contract"
Assert-Check ($events.Count -le 50 -and @($events | Where-Object { $_.type -ne 'LOGIN_FAILED' }).Count -eq 0) "Event filter contract"

Write-Host "ALL PASS: $passed checks (read-only)"
Write-Host "Open $base/ to review the UI and optionally run a synthetic scenario."
