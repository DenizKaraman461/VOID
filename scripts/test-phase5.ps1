param([switch]$WriteTest)
$ErrorActionPreference = 'Stop'
$Base = 'http://127.0.0.1:8080'
$script:Passed = 0

function Check([bool]$Condition, [string]$Name) {
    if (-not $Condition) { throw "FAIL: $Name" }
    $script:Passed++
    Write-Host "PASS: $Name"
}
function Get-Json([string]$Path) {
    $r = Invoke-WebRequest -UseBasicParsing -Uri ($Base + $Path) -Method Get
    $parsed = ConvertFrom-Json -InputObject $r.Content
    foreach ($item in @($parsed)) { if ($null -ne $item) { $item } }
}
function Expect-400([string]$Path, [string]$Body = '') {
    $actual = 0
    try {
        if ($Body -eq '') {
            $null = Invoke-WebRequest -UseBasicParsing -Uri ($Base + $Path) -Method Get
        } else {
            $null = Invoke-WebRequest -UseBasicParsing -Uri ($Base + $Path) -Method Post -ContentType 'application/json' -Body $Body
        }
    } catch {
        if ($null -eq $_.Exception.Response) { throw }
        $actual = [int]$_.Exception.Response.StatusCode
    }
    Check ($actual -eq 400) "HTTP 400: $Path"
}
function Send-Event([string]$Type, [string]$User, [string]$Ip) {
    $body = @{type=$Type; userName=$User; ipAddress=$Ip} | ConvertTo-Json -Compress
    $null = Invoke-RestMethod -Uri ($Base + '/api/events') -Method Post -ContentType 'application/json' -Body $body
}
function Sorted-NewestFirst($Rows, [string]$Field) {
    for ($i=1; $i -lt $Rows.Count; $i++) {
        $prev = [datetime]$Rows[$i-1].$Field
        $curr = [datetime]$Rows[$i].$Field
        if ($prev -lt $curr) { return $false }
        if ($prev -eq $curr -and $Rows[$i-1].id -lt $Rows[$i].id) { return $false }
    }
    return $true
}

$health = Get-Json '/api/health'
Check ($health.status -eq 'RUNNING' -and $health.version -eq '0.5') 'Health / version'
$events = @(Get-Json '/api/events?limit=3')
Check ($events.Count -le 3) 'Event limit'
Check (Sorted-NewestFirst $events 'timestamp') 'Event descending sort'
$alerts = @(Get-Json '/api/alerts?limit=3')
Check ($alerts.Count -le 3) 'Alert limit'
Check (Sorted-NewestFirst $alerts 'endTime') 'Alert descending sort'
$filtered = @(Get-Json '/api/events?type=LOGIN_FAILED&limit=20')
Check (@($filtered | Where-Object {$_.type -ne 'LOGIN_FAILED'}).Count -eq 0) 'Event type filter'
$filtered = @(Get-Json '/api/alerts?severity=HIGH&limit=20')
Check (@($filtered | Where-Object {$_.severity -ne 'HIGH'}).Count -eq 0) 'Alert severity filter'
$filtered = @(Get-Json '/api/alerts?threatType=BRUTE_FORCE&severity=MEDIUM&limit=20')
Check (@($filtered | Where-Object {$_.threatType -ne 'BRUTE_FORCE' -or $_.severity -ne 'MEDIUM'}).Count -eq 0) 'Combined alert filter'
$unknown = 'missing_' + [guid]::NewGuid().ToString('N')
Check (@(Get-Json "/api/events?userName=$unknown").Count -eq 0) 'Empty result for missing username'
$stats = Get-Json '/api/dashboard/stats'
Check ($stats.totalEvents -eq ($stats.successfulLogins + $stats.failedLogins)) 'Event stats totals'
$severityTotal = ($stats.alertsBySeverity.PSObject.Properties | ForEach-Object { $_.Value } | Measure-Object -Sum).Sum
$typeTotal = ($stats.alertsByType.PSObject.Properties | ForEach-Object { $_.Value } | Measure-Object -Sum).Sum
Check ($stats.totalAlerts -eq $severityTotal -and $stats.totalAlerts -eq $typeTotal) 'Alert stats totals'
Expect-400 '/api/events?limit=0'
Expect-400 '/api/alerts?limit=501'
Expect-400 '/api/events?type=INVALID'
Expect-400 '/api/alerts?severity=INVALID'
Expect-400 '/api/events?ipAddress=999.1.1.1'
Expect-400 '/api/events' '{"type":"INVALID","userName":"smoke","ipAddress":"192.0.2.1"}'

if ($WriteTest) {
    # Only synthetic JSON records sent to localhost. The IP values below are labels,
    # not network destinations. Pick unused documentation IP labels for this run.
    $free = @()
    for ($n=10; $n -le 254 -and $free.Count -lt 9; $n++) {
        $ip = "198.51.100.$n"
        if (@(Get-Json "/api/events?ipAddress=$ip&limit=1").Count -eq 0) { $free += $ip }
    }
    if ($free.Count -lt 9) { throw 'Not enough unused synthetic IP labels for the test.' }
    $run = 'phase5_' + [guid]::NewGuid().ToString('N').Substring(0,12)
    for ($i=1; $i -le 6; $i++) { Send-Event 'LOGIN_FAILED' "${run}_comp" $free[0] }
    Start-Sleep -Milliseconds 150
    Send-Event 'LOGIN_SUCCESS' "${run}_comp" $free[0]
    for ($i=1; $i -le 6; $i++) { Send-Event 'LOGIN_FAILED' "${run}_spray_$i" $free[1] }
    for ($i=2; $i -le 7; $i++) { Send-Event 'LOGIN_FAILED' "${run}_distributed" $free[$i] }
    for ($i=1; $i -le 4; $i++) { Send-Event 'LOGIN_FAILED' "${run}_below" $free[8] }

    $rows = @(Get-Json "/api/alerts?ipAddress=$($free[0])")
    $bf = @($rows | Where-Object {$_.threatType -eq 'BRUTE_FORCE'})
    $ac = @($rows | Where-Object {$_.threatType -eq 'POSSIBLE_ACCOUNT_COMPROMISE'})
    Check ($rows.Count -eq 2 -and $bf.Count -eq 1 -and $bf[0].failedAttempts -eq 6) 'Brute force + dedup'
    Check ($ac.Count -eq 1 -and $ac[0].failedAttempts -eq 5) 'Account compromise + dedup'
    $rows = @(Get-Json "/api/alerts?ipAddress=$($free[1])")
    $spray = @($rows | Where-Object {$_.threatType -eq 'POSSIBLE_PASSWORD_SPRAYING'})
    $bf = @($rows | Where-Object {$_.threatType -eq 'BRUTE_FORCE'})
    Check ($rows.Count -eq 2 -and $spray.Count -eq 1 -and $spray[0].failedAttempts -eq 6 -and $bf.Count -eq 1 -and $bf[0].failedAttempts -eq 6) 'Spraying + dedup'
    $rows = @(Get-Json "/api/alerts?targetUser=${run}_distributed&threatType=POSSIBLE_DISTRIBUTED_BRUTE_FORCE")
    Check ($rows.Count -eq 1 -and $rows[0].failedAttempts -eq 6) 'Distributed + dedup'
    Check (@(Get-Json "/api/alerts?ipAddress=$($free[8])").Count -eq 0) 'Below threshold'
    $rows = @(Get-Json "/api/events?type=LOGIN_FAILED&ipAddress=$($free[0])&userName=${run}_comp")
    Check ($rows.Count -eq 6) 'Combined event filter and persisted events'
    Write-Host 'Write test inserted 23 synthetic events; expected 5 new alerts.'
}
Write-Host "ALL PASS: $script:Passed checks"
