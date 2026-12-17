<#
  Captures a real AS-REP roast from the WS01 foothold against the DC01 KDC, hands-off.

  Trigger: on WS01, run Invoke-AsRepRoast against svc-asrep (an account with pre-auth disabled). It sends a
  bare AS-REQ with no credential; the KDC returns an AS-REP whose enc-part is locked with svc-asrep's own
  key (RC4-HMAC) - an offline-crackable $krb5asrep$23$ hash. On the wire: AS-REQ then AS-REP, nothing else.

  Captured with pktmon on WS01 (primary) and DC01 (cross-check). Output to captures\<Name>\ (gitignored):
    ws01.pcapng, dc01.pcapng, dc01-events.xml (4768, Pre-Auth Type 0 for svc-asrep), capture.json.

  Run Setup-RedTeamTargets.ps1 once first. Then:  .\Capture-AsrepRoast.ps1 [-Name asrep-roast]
#>
param([string]$Name = 'asrep-roast', [string]$User = 'svc-asrep')
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\Lab.psm1" -Force

$guest = Import-Clixml "$HOME\lab-guest.cred"
$da    = New-Object pscredential ('CORP\Administrator', $guest.Password)
$out   = Join-Path (Split-Path $PSScriptRoot) "captures\$Name"
New-Item -ItemType Directory -Force $out | Out-Null
$roasterSrc = Get-Content "$PSScriptRoot\Invoke-AsRepRoast.ps1" -Raw

$pktStart = {
  param($file)
  New-Item -ItemType Directory -Force C:\cap | Out-Null
  pktmon stop 2>$null | Out-Null
  pktmon filter remove | Out-Null
  Remove-Item "C:\cap\$file.*" -ErrorAction SilentlyContinue
  pktmon start --capture --comp nics --pkt-size 0 -f "C:\cap\$file.etl" | Out-Null
  "pktmon capturing on $env:COMPUTERNAME"
}
$pktStop = {
  param($file)
  pktmon stop | Out-Null
  pktmon etl2pcap "C:\cap\$file.etl" -o "C:\cap\$file.pcapng" | Out-Null
  "pktmon stopped on $env:COMPUTERNAME, $((Get-Item "C:\cap\$file.pcapng").Length) bytes"
}

# 1. Clean WS01 Kerberos state, start captures on both.
Invoke-Command -VMName WS01 -Credential $da -ScriptBlock {
  klist purge | Out-Null; klist purge -li 0x3e7 | Out-Null; ipconfig /flushdns | Out-Null
  'WS01 tickets and DNS cache cleared'
} | ForEach-Object { Write-Log $_ }
Invoke-Command -VMName DC01 -Credential $da -ScriptBlock $pktStart -ArgumentList 'dc01' | ForEach-Object { Write-Log $_ }
Invoke-Command -VMName WS01 -Credential $da -ScriptBlock $pktStart -ArgumentList 'ws01' | ForEach-Object { Write-Log $_ }
$t0 = (Get-Date).ToUniversalTime()
Start-Sleep 2

# 2. The trigger: roast the target account from WS01 (no credential sent).
$res = Invoke-Command -VMName WS01 -Credential $da -ScriptBlock {
  param($src, $user, $realm, $kdc)
  $sb = [scriptblock]::Create($src)
  & $sb -User $user -Realm $realm -Kdc $kdc
} -ArgumentList $roasterSrc, $User, 'CORP.LAB', '192.168.50.10'
Write-Log "WS01 roast ${User}: $($res.Reply) (msg-type $($res.MsgType), $($res.RespLen) bytes)"
Start-Sleep 3

# 3. Stop captures, collect evidence.
Invoke-Command -VMName WS01 -Credential $da -ScriptBlock $pktStop -ArgumentList 'ws01' | ForEach-Object { Write-Log $_ }
Invoke-Command -VMName DC01 -Credential $da -ScriptBlock $pktStop -ArgumentList 'dc01' | ForEach-Object { Write-Log $_ }

$s = New-PSSession -VMName WS01 -Credential $da
Copy-Item -FromSession $s 'C:\cap\ws01.pcapng' -Destination "$out\ws01.pcapng" -Force
$osWs = Invoke-Command -Session $s { $o = Get-CimInstance Win32_OperatingSystem; "$($o.Caption) build $($o.BuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)" }
Remove-PSSession $s
$s = New-PSSession -VMName DC01 -Credential $da
Copy-Item -FromSession $s 'C:\cap\dc01.pcapng' -Destination "$out\dc01.pcapng" -Force
$events = Invoke-Command -Session $s -ScriptBlock {
  param($since, $user)
  Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4768; StartTime = $since.ToLocalTime() } -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match $user } | ForEach-Object { $_.ToXml() }
} -ArgumentList $t0, $User
$osDc = Invoke-Command -Session $s { $o = Get-CimInstance Win32_OperatingSystem; "$($o.Caption) build $($o.BuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)" }
Remove-PSSession $s
"<Events>$($events -join '')</Events>" | Set-Content "$out\dc01-events.xml" -Encoding utf8

[ordered]@{
  name = $Name; capturedUtc = $t0.ToString('o')
  trigger = "WS01: Invoke-AsRepRoast -User $User -Realm CORP.LAB -Kdc 192.168.50.10 (no credential sent)"
  ws01 = [string]$osWs; dc01 = [string]$osDc; dcEvents = @($events).Count
} | ConvertTo-Json | Set-Content "$out\capture.json" -Encoding utf8
Write-Log "Saved to $out ($(@($events).Count) DC 4768 events for $User)"
