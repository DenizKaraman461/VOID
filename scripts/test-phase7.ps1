param([switch]$WriteTest)
$ErrorActionPreference = 'Stop'
$Base = 'http://127.0.0.1:8080'
$script:Passed = 0
$Threat = 'POSSIBLE_UNUSUAL_LOGIN'

function Check([bool]$Condition, [string]$Name) {
    if (-not $Condition) { throw "FAIL: $Name" }
    $script:Passed++
    Write-Host "PASS: $Name"
}

function Get-Json([string]$Path) {
    $r = Invoke-WebRequest -UseBasicParsing -Uri ($Base + $Path) -Method Get -TimeoutSec 10
    $parsed = ConvertFrom-Json -InputObject $r.Content
    foreach ($item in @($parsed)) { if ($null -ne $item) { $item } }
}

function Send-Event([string]$Type, [string]$UserName, [string]$Ip) {
    $body = @{type=$Type; userName=$UserName; ipAddress=$Ip} | ConvertTo-Json -Compress
    $event = Invoke-RestMethod -Uri ($Base + '/api/events') -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 10
    if ($null -eq $event.id) { throw 'Event was not acknowledged.' }
    # Keep consecutive events strictly ordered at the database timestamp precision.
    Start-Sleep -Milliseconds 150
}

function Seed([string]$UserName, [string]$Ip, [int]$Count) {
    for ($i=0; $i -lt $Count; $i++) { Send-Event 'LOGIN_SUCCESS' $UserName $Ip }
}

function User-Alerts([string]$UserName) {
    Get-Json "/api/alerts?targetUser=$UserName&limit=50"
}

$health = Get-Json '/api/health'
Check ($health.status -eq 'RUNNING') 'Backend health'
$stats = Get-Json '/api/dashboard/stats'
Check ($null -ne $stats.alertsByType.POSSIBLE_UNUSUAL_LOGIN) 'Behavioral statistics contract'
$rows = @(Get-Json "/api/alerts?threatType=$Threat&limit=50")
Check (@($rows | Where-Object { $_.threatType -ne $Threat }).Count -eq 0) 'Behavioral alert filter'
$html = Invoke-WebRequest -UseBasicParsing -Uri "$Base/" -TimeoutSec 10
Check ($html.Content -match 'id="behavior-alert-count"' -and $html.Content -match 'value="risky"') 'Behavioral dashboard controls'
$js = Invoke-WebRequest -UseBasicParsing -Uri "$Base/dashboard.js" -TimeoutSec 10
Check ($js.Content -match 'POSSIBLE_UNUSUAL_LOGIN' -and $js.Content -match 'Heuristic risk score') 'Behavioral dashboard evidence support'

if ($WriteTest) {
    # All requests target localhost. IPs are documentation-only labels in synthetic JSON.
    # Reserve unused labels so previous scenarios cannot affect the test.
    $free = @()
    for ($n=10; $n -le 254 -and $free.Count -lt 7; $n++) {
        $ip = "203.0.113.$n"
        if (@(Get-Json "/api/events?ipAddress=$ip&limit=1").Count -eq 0) { $free += $ip }
    }
    if ($free.Count -lt 7) { throw 'Not enough unused synthetic IP labels.' }
    $run = 'phase7_' + [guid]::NewGuid().ToString('N').Substring(0,12)
    $before = Get-Json '/api/dashboard/stats'

    Seed "${run}_cold" $free[0] 2
    Send-Event 'LOGIN_SUCCESS' "${run}_cold" $free[1]
    Check (@(User-Alerts "${run}_cold").Count -eq 0) 'Cold start: no anomaly below three prior successes'

    Seed "${run}_known" $free[2] 4
    Check (@(User-Alerts "${run}_known").Count -eq 0) 'Known source: no anomaly'

    Seed "${run}_novel" $free[3] 3
    Send-Event 'LOGIN_SUCCESS' "${run}_novel" $free[4]
    $novel = @(User-Alerts "${run}_novel")
    Check ($novel.Count -eq 1 -and $novel[0].threatType -eq $Threat -and $novel[0].severity -eq 'MEDIUM' -and $novel[0].failedAttempts -eq 0 -and $novel[0].ipAddress -eq $free[4]) 'Novel source: one MEDIUM alert'
    Check ($novel[0].details -match 'Risk score: 50/100' -and $novel[0].details -match 'Baseline: 3 earlier successes') 'Novel source: score and profile evidence'
    Send-Event 'LOGIN_SUCCESS' "${run}_novel" $free[4]
    Check (@(User-Alerts "${run}_novel").Count -eq 1) 'Repeat success learns source; no duplicate alert'

    Seed "${run}_risk" $free[5] 3
    for ($i=0; $i -lt 3; $i++) { Send-Event 'LOGIN_FAILED' "${run}_risk" $free[6] }
    Check (@(User-Alerts "${run}_risk").Count -eq 0) 'Three failures alone: no anomaly'
    Send-Event 'LOGIN_SUCCESS' "${run}_risk" $free[6]
    $high = @(User-Alerts "${run}_risk")
    Check ($high.Count -eq 1 -and $high[0].threatType -eq $Threat -and $high[0].severity -eq 'HIGH' -and $high[0].failedAttempts -eq 3 -and $high[0].ipAddress -eq $free[6]) 'Novel source after failures: one HIGH alert'
    Check ($high[0].details -match 'Risk score: 80/100' -and $high[0].details -match 'Baseline: 3 earlier successes') 'High-risk score and evidence'
    Check (@(Get-Json "/api/alerts?targetUser=${run}_risk&threatType=$Threat&severity=HIGH").Count -eq 1) 'Combined behavior/type/severity filter'

    $after = Get-Json '/api/dashboard/stats'
    Check (($after.totalEvents - $before.totalEvents) -eq 19 -and ($after.successfulLogins - $before.successfulLogins) -eq 16 -and ($after.failedLogins - $before.failedLogins) -eq 3) 'Event persistence totals (+19, +16 successes, +3 failures)'
    Check (($after.totalAlerts - $before.totalAlerts) -eq 2 -and ($after.alertsByType.POSSIBLE_UNUSUAL_LOGIN - $before.alertsByType.POSSIBLE_UNUSUAL_LOGIN) -eq 2 -and ($after.alertsBySeverity.HIGH - $before.alertsBySeverity.HIGH) -eq 1) 'Alert totals (+2 unusual, +1 HIGH)'
    Write-Host "Synthetic test account prefix: $run"
    Write-Host 'Write test inserted 19 fictional records and 2 new behavioral alerts. No records deleted.'
}
Write-Host "ALL PASS: $script:Passed checks"
