[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$ErrorActionPreference = 'Stop'
$digest = 'F50BA67B02A5E33F0B485E18E079386CC848928D69403B0841A80ABBEF5891EA'
$worker = Join-Path $env:ProgramFiles "CC Assistant Runtime\$digest\cc-wfp-guard.exe"
$made = @()
$metric = Get-Random -Minimum 15000 -Maximum 30000
$result = [ordered]@{Baseline=''; TemporaryRoute=''; AfterRemoval=''; RoutesAdded=0; Removed=0; Stage='preflight'; Outcome=''; ErrorCode=''}

function Read-Guard {
    $raw = & $worker global-status
    if ($LASTEXITCODE -ne 0) {throw 'guard-read'}
    $status = $raw | ConvertFrom-Json
    if ($status.mode -ne 'tun' -or !$status.strict -or !$status.watching -or !$status.upstream) {throw 'guard-inactive'}
    return [uint64]$status.interfaceLuid
}

function Verify-Guard {
    if ((Read-Guard) -ne $registered) {throw 'guard-changed'}
    $raw = & $env:CC_TRIAL_EXE --peers
    if ($LASTEXITCODE -ne 0) {throw 'peers-read'}
    $current = @((ConvertFrom-Json -InputObject $raw) | Where-Object {$_})
    if (($current -join ',') -ne ($peers -join ',')) {throw 'peers-changed'}
}

function Get-RouteIndex($ip) {
    $chosen = @(Find-NetRoute -RemoteIPAddress $ip | Where-Object {$_.DestinationPrefix})
    if ($chosen.Count -ne 1) {throw 'route-ambiguous'}
    return [int]$chosen[0].InterfaceIndex
}

function Test-LocalProxy {
    $listener = @(Get-NetTCPConnection -State Listen -LocalPort 10808 | Where-Object {$_.LocalAddress -in '127.0.0.1','0.0.0.0'})
    if ($listener.Count -ne 1) {throw 'listener'}
    $owner = Get-Process -Id $listener[0].OwningProcess
    if ($owner.ProcessName -notin 'xray','sing-box','sing-box-client' -or $owner.SessionId -ne (Get-Process -Id $PID).SessionId) {throw 'listener'}
    $status = & "$env:SystemRoot\System32\curl.exe" -q -s --proxy http://127.0.0.1:10808 --noproxy invalid.example --max-time 20 -o NUL -w '%{http_code}' https://www.gstatic.com/generate_204
    return ('curl={0} HTTP={1}' -f $LASTEXITCODE,$status)
}

function Find-PhysicalGateway {
    $candidates = @(foreach ($nic in @(Get-NetAdapter -Physical | Where-Object {$_.Status -eq 'Up'})) {
        $idx = $nic.InterfaceIndex
        if ($idx -eq $tunIndex) {continue}
        $iface = Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4
        foreach ($route in $defaults | Where-Object {$_.InterfaceIndex -eq $idx -and $_.NextHop -ne '0.0.0.0'}) {
            [pscustomobject]@{Index=$idx; Gateway=$route.NextHop; Score=([int]$iface.InterfaceMetric+[int]$route.RouteMetric)}
        }
    })
    $ordered = @($candidates | Sort-Object Score)
    if (!$ordered.Count -or ($ordered.Count -gt 1 -and $ordered[0].Score -eq $ordered[1].Score)) {throw 'no-unique-physical-gateway'}
    return $ordered[0]
}

try {
    if (!(Test-Path -LiteralPath $worker) -or (Get-FileHash -LiteralPath $worker).Hash -ne $digest) {throw 'worker-version'}
    $registered = Read-Guard
    $tun = @(Get-NetAdapter -IncludeHidden | Where-Object {$_.NetLuid -eq $registered -and $_.Status -eq 'Up'})
    if ($tun.Count -ne 1) {throw 'tun-identity'}
    $tunIndex = $tun[0].InterfaceIndex
    $raw = & $env:CC_TRIAL_EXE --peers
    if ($LASTEXITCODE -ne 0) {throw 'peers-read'}
    $peers = @((ConvertFrom-Json -InputObject $raw) | Where-Object {$_})
    if (!$peers.Count -or $peers.Count -gt 24) {throw 'peers-count'}
    $result.Stage = 'baseline'
    $result.Baseline = Test-LocalProxy
    if ($result.Baseline -eq 'curl=0 HTTP=204') {
        $result.Outcome = 'baseline-online-no-change'
    } elseif ($result.Baseline -notmatch '^curl=[1-9][0-9]* HTTP=000$') {
        $result.Outcome = 'different-baseline-no-change'
    } else {
        Verify-Guard
        $result.Stage = 'route-precheck'
        $existing = @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore)
        $defaults = @($existing | Where-Object {$_.DestinationPrefix -eq '0.0.0.0/0'})
        $path = Find-PhysicalGateway
        $targets = @(foreach ($ip in $peers) {
            if ((Get-RouteIndex $ip) -ne $tunIndex) {continue}
            if ($ip -in '1.1.1.1','8.8.8.8' -or $existing.DestinationPrefix -contains "$ip/32") {throw 'existing-or-reserved-host-route'}
            $ip
        })
        if (!$targets.Count) {throw 'first-hops-already-outside-tun'}
        $result.Stage = 'temporary-route'
        foreach ($ip in $targets) {
            $prefix = "$ip/32"
            New-NetRoute -DestinationPrefix $prefix -InterfaceIndex $path.Index -NextHop $path.Gateway -RouteMetric $metric -PolicyStore ActiveStore -ValidLifetime ([TimeSpan]::FromSeconds(90)) -PreferredLifetime ([TimeSpan]::FromSeconds(90)) -ErrorAction Stop | Out-Null
            $made += $prefix
            $result.RoutesAdded = $made.Count
            if ((Get-RouteIndex $ip) -ne $path.Index) {throw 'physical-route-unverified'}
        }
        Verify-Guard
        $result.TemporaryRoute = Test-LocalProxy
        Verify-Guard
        foreach ($ip in $targets) {
            if ((Get-RouteIndex $ip) -ne $path.Index) {throw 'physical-route-changed'}
        }
        $result.Outcome = if ($result.TemporaryRoute -eq 'curl=0 HTTP=204') {'responded-with-host-route'} else {'still-offline-with-host-route'}
    }
} catch {
    $result.Outcome = 'inconclusive'
    $code = $_.Exception.Message
    $result.ErrorCode = if ($code -match '^[a-z-]+$') {$code} else {$_.Exception.GetType().Name}
} finally {
    foreach ($prefix in $made) {
        try {
            $ours = @(Get-NetRoute -PolicyStore ActiveStore -AddressFamily IPv4 | Where-Object {
                $_.DestinationPrefix -eq $prefix -and $_.InterfaceIndex -eq $path.Index -and $_.NextHop -eq $path.Gateway -and $_.RouteMetric -eq $metric
            })
            if ($ours.Count -eq 1) { $ours[0] | Remove-NetRoute -Confirm:$false }
            $left = @(Get-NetRoute -PolicyStore ActiveStore -AddressFamily IPv4 | Where-Object {
                $_.DestinationPrefix -eq $prefix -and $_.InterfaceIndex -eq $path.Index -and $_.NextHop -eq $path.Gateway -and $_.RouteMetric -eq $metric
            })
            if ($left.Count) {throw 'cleanup-readback'}
            $result.Removed++
        } catch { $result.Outcome = 'cleanup-unconfirmed-90s-lease' }
    }
}
if ($made.Count -and $result.Removed -eq $made.Count) {
    try { Verify-Guard; $result.AfterRemoval = Test-LocalProxy } catch { $result.AfterRemoval = 'unavailable' }
}
$result | ConvertTo-Json -Compress
