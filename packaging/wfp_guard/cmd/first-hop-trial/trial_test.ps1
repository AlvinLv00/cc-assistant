# Exercise the embedded Windows PowerShell script with in-memory network state.
$ErrorActionPreference='Stop'
$src=Get-Content -Raw -Encoding UTF8 (Join-Path $PSScriptRoot 'trial.ps1')
$src=$src.Replace('& $worker global-status','MockGuard').Replace('& $env:CC_TRIAL_EXE --peers','MockPeers')
$src=[regex]::Replace($src,'(?m)^    \$status = & "\$env:SystemRoot[^\r\n]+','    $status = MockProbe')
foreach ($name in 'Test-Path','Get-FileHash','Get-NetTCPConnection','Get-Process','Get-NetAdapter','Get-NetIPInterface','Get-NetRoute','Find-NetRoute','New-NetRoute','Remove-NetRoute') { $src=$src.Replace($name,'Fixture'+$name) }
$test=[scriptblock]::Create($src)
function FixtureTest-Path {return $true}
function FixtureGet-FileHash {return @{Hash=$digest}}
function MockGuard {$global:LASTEXITCODE=0; return '{"mode":"tun","strict":true,"watching":true,"upstream":true,"interfaceLuid":100}'}
function MockPeers {$global:LASTEXITCODE=0; return '["8.8.4.4","9.9.9.9"]'}
function MockProbe {
    $global:LASTEXITCODE=0
    if ($scenario -eq 'online' -or $script:routes.Count -eq 2) {return '204'}
    $global:LASTEXITCODE=28
    return '000'
}
function FixtureGet-NetTCPConnection {return @{LocalAddress='127.0.0.1';OwningProcess=21}}
function FixtureGet-Process {return @{ProcessName='xray';SessionId=3}}
function FixtureGet-NetAdapter {
    param([switch]$Physical,[switch]$IncludeHidden)
    if ($Physical){return @{Status='Up';InterfaceIndex=5}}
    return @{Status='Up';NetLuid=100;InterfaceIndex=13}
}
function FixtureGet-NetIPInterface {return @{InterfaceMetric=10}}
function FixtureGet-NetRoute {
    [pscustomobject]@{DestinationPrefix='0.0.0.0/0';InterfaceIndex=5;NextHop='192.168.1.1';RouteMetric=10}
    foreach($r in $script:routes.Values){$r}
}
function FixtureFind-NetRoute {
    param($RemoteIPAddress)
    $idx=13
    if ($script:routes.ContainsKey("$RemoteIPAddress/32") -and $scenario -ne 'conflict') {$idx=5}
    return @{DestinationPrefix='0.0.0.0/1';InterfaceIndex=$idx}
}
function FixtureNew-NetRoute {
    param($DestinationPrefix,$InterfaceIndex,$NextHop,$RouteMetric,$PolicyStore,$ValidLifetime,$PreferredLifetime)
    if ($scenario -eq 'partial' -and $script:routes.Count -eq 1){throw 'simulated-failure'}
    if ($ValidLifetime.TotalSeconds -ne 90 -or $PolicyStore -ne 'ActiveStore'){throw 'unsafe-route'}
    $script:routes[$DestinationPrefix]=[pscustomobject]@{DestinationPrefix=$DestinationPrefix;InterfaceIndex=$InterfaceIndex;NextHop=$NextHop;RouteMetric=$RouteMetric}
    $script:created++
}
function FixtureRemove-NetRoute {
    [CmdletBinding(SupportsShouldProcess)]param([Parameter(ValueFromPipeline)]$InputObject)
    process {$script:routes.Remove($InputObject.DestinationPrefix)}
}
foreach($scenario in 'recover','online','conflict','partial'){
    $script:created=0
    $script:routes=@{}
    if ($scenario -eq 'conflict') {$script:routes['8.8.4.4/32']=[pscustomobject]@{DestinationPrefix='8.8.4.4/32';InterfaceIndex=13;RouteMetric=2;NextHop='0.0.0.0'}}
    $r=(& $test)|ConvertFrom-Json
    switch($scenario){
        'recover' { $ok=$r.Outcome -eq 'responded-with-host-route' -and $r.AfterRemoval -eq 'curl=28 HTTP=000' -and $r.Removed -eq 2 -and !$script:routes.Count }
        'online' { $ok=$r.Outcome -eq 'baseline-online-no-change' -and !$script:created }
        'conflict' { $ok=$r.ErrorCode -eq 'existing-or-reserved-host-route' -and !$script:created -and $script:routes.Count -eq 1 }
        'partial' { $ok=$r.Outcome -eq 'inconclusive' -and $r.Removed -eq 1 -and !$script:routes.Count }
    }
    if (!$ok) {throw "$scenario failed: $($r|ConvertTo-Json -Compress)"}
    Write-Output "$scenario OK"
}
