<#
  Captures one real domain sign-in for the Kerberos lessons (plan lessons 2-4), hands-off.

  Trigger: on WS01, map \\fs01.corp.lab\share with CORP\alice's credential. That one action produces
  AS-REQ / KRB-ERROR / AS-REQ / AS-REP, TGS-REQ / TGS-REP for cifs/fs01, then SMB2 with an AP-REQ / AP-REP.

  Captured with pktmon on WS01 (primary) and DC01 (cross-check). Output goes to captures\<Name>\ (gitignored):
    ws01.pcapng, dc01.pcapng, dc01-events.xml (4768/4769), ws01-klist.txt, capture.json (metadata, no secrets)

  .\Capture-Signin.ps1 [-Name signin]
#>
param([string]$Name = 'signin')
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\Lab.psm1" -Force

$guest = Import-Clixml "$HOME\lab-guest.cred"
$da    = New-Object pscredential ('CORP\Administrator', $guest.Password)
$alice = Import-Clixml "$HOME\lab-alice.cred"
$out   = Join-Path (Split-Path $PSScriptRoot) "captures\$Name"
New-Item -ItemType Directory -Force $out | Out-Null

# 1. File share on FS01
Invoke-Command -VMName FS01 -Credential $da -ScriptBlock {
  New-Item -ItemType Directory -Force C:\Share | Out-Null
  Set-Content C:\Share\readme.txt 'Hello from FS01. You reached this file with a Kerberos service ticket.'
  if (-not (Get-SmbShare -Name share -ErrorAction SilentlyContinue)) { New-SmbShare -Name share -Path C:\Share -ReadAccess 'CORP\Domain Users' | Out-Null }
  "FS01 share ready: $((Get-SmbShare share).Path)"
} | ForEach-Object { Write-Log $_ }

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

# 2. Clean client state, start captures
Invoke-Command -VMName WS01 -Credential $da -ScriptBlock {
  Get-PSDrive -Name S -ErrorAction SilentlyContinue | Remove-PSDrive -Force
  Get-SmbMapping -ErrorAction SilentlyContinue | Remove-SmbMapping -Force -ErrorAction SilentlyContinue
  klist purge | Out-Null; klist purge -li 0x3e7 | Out-Null; ipconfig /flushdns | Out-Null
  'WS01 tickets and DNS cache cleared'
} | ForEach-Object { Write-Log $_ }
Invoke-Command -VMName DC01 -Credential $da -ScriptBlock $pktStart -ArgumentList 'dc01' | ForEach-Object { Write-Log $_ }
Invoke-Command -VMName WS01 -Credential $da -ScriptBlock $pktStart -ArgumentList 'ws01' | ForEach-Object { Write-Log $_ }
$t0 = (Get-Date).ToUniversalTime()
Start-Sleep 2

# 3. The trigger: alice opens the share
Invoke-Command -VMName WS01 -Credential $da -ScriptBlock {
  param($cred)
  New-PSDrive -Name S -PSProvider FileSystem -Root '\\fs01.corp.lab\share' -Credential $cred | Out-Null
  $txt = Get-Content S:\readme.txt
  Remove-PSDrive S -Force
  "alice read: $txt"
} -ArgumentList $alice | ForEach-Object { Write-Log "WS01 $_" }
Start-Sleep 3

# 4. Stop captures, collect evidence
Invoke-Command -VMName WS01 -Credential $da -ScriptBlock $pktStop -ArgumentList 'ws01' | ForEach-Object { Write-Log $_ }
Invoke-Command -VMName DC01 -Credential $da -ScriptBlock $pktStop -ArgumentList 'dc01' | ForEach-Object { Write-Log $_ }

$s = New-PSSession -VMName WS01 -Credential $da
Copy-Item -FromSession $s 'C:\cap\ws01.pcapng' -Destination "$out\ws01.pcapng" -Force
$osWs = Invoke-Command -Session $s { $o = Get-CimInstance Win32_OperatingSystem; "$($o.Caption) build $($o.BuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)" }
Remove-PSSession $s
$s = New-PSSession -VMName DC01 -Credential $da
Copy-Item -FromSession $s 'C:\cap\dc01.pcapng' -Destination "$out\dc01.pcapng" -Force
$events = Invoke-Command -Session $s -ScriptBlock {
  param($since)
  Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4768, 4769, 4771; StartTime = $since.ToLocalTime() } -ErrorAction SilentlyContinue |
    Where-Object { $_.Message -match 'alice' } | ForEach-Object { $_.ToXml() }
} -ArgumentList $t0
$osDc = Invoke-Command -Session $s { $o = Get-CimInstance Win32_OperatingSystem; "$($o.Caption) build $($o.BuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)" }
Remove-PSSession $s
"<Events>$($events -join '')</Events>" | Set-Content "$out\dc01-events.xml" -Encoding utf8

[ordered]@{
  name = $Name; capturedUtc = $t0.ToString('o')
  trigger = 'WS01: New-PSDrive \\fs01.corp.lab\share -Credential CORP\alice, read readme.txt'
  ws01 = [string]$osWs; dc01 = [string]$osDc; dcEvents = @($events).Count
} | ConvertTo-Json | Set-Content "$out\capture.json" -Encoding utf8
Write-Log "Saved to $out ($(@($events).Count) DC events for alice)"
