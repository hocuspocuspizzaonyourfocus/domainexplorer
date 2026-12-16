<#
  Captures one real Active Directory replication exchange between DC01 and DC02, hands-off.

  Trigger: make a distinctive change on DC01 (create/refresh user 'rowan'), then force DC02 to pull the
  domain naming context from DC01. That one action produces, between the two DCs:
    DNS SRV lookup, a Kerberos service ticket for DC01's DRS SPN, an endpoint-mapper port lookup (TCP 135),
    then DCERPC: Bind to DRSUAPI, IDL_DRSBind and IDL_DRSGetNCChanges (payload sealed with RPC privacy).

  Captured with pktmon on DC02 (primary, it initiates the pull) and DC01 (cross-check). Output goes to
  captures\<Name>\ (gitignored): dc02.pcapng, dc01.pcapng, dc02-events.xml (4932/4933 if auditing is on),
  showrepl.txt, capture.json (metadata, no secrets).

  .\Capture-Replication.ps1 [-Name replication]
#>
param([string]$Name = 'replication')
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\Lab.psm1" -Force

$guest = Import-Clixml "$HOME\lab-guest.cred"
$da    = New-Object pscredential ('CORP\Administrator', $guest.Password)
$out   = Join-Path (Split-Path $PSScriptRoot) "captures\$Name"
New-Item -ItemType Directory -Force $out | Out-Null
$domDN = 'DC=corp,DC=lab'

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

# 0. Turn on replication auditing on both DCs so the Security log records 4932/4933 (idempotent).
foreach ($dc in 'DC01', 'DC02') {
  Invoke-Command -VMName $dc -Credential $da -ScriptBlock {
    auditpol /set /subcategory:"Directory Service Replication" /success:enable | Out-Null
    "$env:COMPUTERNAME replication auditing on"
  } | ForEach-Object { Write-Log $_ }
}

# 1. Start captures on both DCs BEFORE the handshake (DC02 is the primary witness). pktmon is kernel-level,
#    so it keeps capturing across the NTDS restart below.
Invoke-Command -VMName DC01 -Credential $da -ScriptBlock $pktStart -ArgumentList 'dc01' | ForEach-Object { Write-Log $_ }
Invoke-Command -VMName DC02 -Credential $da -ScriptBlock $pktStart -ArgumentList 'dc02' | ForEach-Object { Write-Log $_ }
$t0 = (Get-Date).ToUniversalTime()
Start-Sleep 2

# 2. The change on DC01: create or refresh 'rowan' with a timestamped description, so there is a real delta.
$stamp = $t0.ToString('o')
Invoke-Command -VMName DC01 -Credential $da -ScriptBlock {
  param($desc)
  if (Get-ADUser -Filter "SamAccountName -eq 'rowan'") {
    Set-ADUser rowan -Description $desc; 'rowan updated on DC01'
  } else {
    New-ADUser -Name rowan -SamAccountName rowan -UserPrincipalName rowan@corp.lab -Description $desc -Enabled $false
    'rowan created on DC01'
  }
} -ArgumentList "replicated at $stamp" | ForEach-Object { Write-Log "DC01 $_" }

# 3. The trigger: give DC02 a cold start. DCs hold a persistent replication connection with a cached RPC
#    binding, so a plain re-sync skips the handshake. Restarting NTDS drops that connection and purging the
#    SYSTEM tickets forces a fresh Kerberos ticket, so the directory service rebinds to DC01 from scratch and
#    the whole handshake is on the wire: endpoint-mapper port lookup, DCERPC bind to DRSUAPI, DsBind,
#    DsGetNCChanges. pktmon (started above) is already recording when it happens.
#    Done in ONE scriptblock so the already-authenticated PowerShell Direct session survives while NTDS and
#    Netlogon are briefly down; errors are tolerated and we wait for both back up before returning.
Invoke-Command -VMName DC02 -Credential $da -ScriptBlock {
  klist -li 0x3e7 purge 2>&1 | Out-Null
  Stop-Service NTDS -Force -ErrorAction SilentlyContinue           # also stops DNS, DFSR, Netlogon, kdc, IsmServ
  Start-Service NTDS -ErrorAction SilentlyContinue
  foreach ($svc in 'Netlogon', 'DNS', 'kdc', 'DFSR', 'IsmServ') { Start-Service $svc -ErrorAction SilentlyContinue }
  for ($i = 0; $i -lt 40; $i++) { if ((Get-Service NTDS).Status -eq 'Running' -and (Get-Service Netlogon).Status -eq 'Running') { break }; Start-Sleep 2 }
  "DC02 NTDS restarted (NTDS=$((Get-Service NTDS).Status), Netlogon=$((Get-Service Netlogon).Status); connection and ticket cache cleared)"
} | ForEach-Object { Write-Log $_ }
Start-Sleep 10
$repl = Invoke-Command -VMName DC02 -Credential $da -ScriptBlock { repadmin /replicate DC02 DC01 $using:domDN /force 2>&1 }
Write-Log "DC02 repadmin /replicate: $($repl -join ' ')"
Start-Sleep 3

# 4. Stop captures, collect evidence.
Invoke-Command -VMName DC02 -Credential $da -ScriptBlock $pktStop -ArgumentList 'dc02' | ForEach-Object { Write-Log $_ }
Invoke-Command -VMName DC01 -Credential $da -ScriptBlock $pktStop -ArgumentList 'dc01' | ForEach-Object { Write-Log $_ }

$s = New-PSSession -VMName DC02 -Credential $da
Copy-Item -FromSession $s 'C:\cap\dc02.pcapng' -Destination "$out\dc02.pcapng" -Force
$osDc2  = Invoke-Command -Session $s { $o = Get-CimInstance Win32_OperatingSystem; "$($o.Caption) build $($o.BuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)" }
$showrepl = Invoke-Command -Session $s { repadmin /showrepl DC02 /csv }
$rowanOnDc2 = Invoke-Command -Session $s { try { (Get-ADUser rowan -Server DC02 -Properties Description).Description } catch { 'not present' } }
$events = Invoke-Command -Session $s -ScriptBlock {
  param($since)
  Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4932, 4933; StartTime = $since.ToLocalTime() } -ErrorAction SilentlyContinue | ForEach-Object { $_.ToXml() }
} -ArgumentList $t0
Remove-PSSession $s
$s = New-PSSession -VMName DC01 -Credential $da
Copy-Item -FromSession $s 'C:\cap\dc01.pcapng' -Destination "$out\dc01.pcapng" -Force
$osDc1 = Invoke-Command -Session $s { $o = Get-CimInstance Win32_OperatingSystem; "$($o.Caption) build $($o.BuildNumber).$((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').UBR)" }
Remove-PSSession $s

"<Events>$($events -join '')</Events>" | Set-Content "$out\dc02-events.xml" -Encoding utf8
$showrepl | Set-Content "$out\showrepl.txt" -Encoding utf8

[ordered]@{
  name = $Name; capturedUtc = $t0.ToString('o')
  trigger = "DC01: create/update user rowan; DC02: repadmin /replicate DC02 DC01 $domDN /force"
  dc01 = [string]$osDc1; dc02 = [string]$osDc2
  rowanOnDc02 = [string]$rowanOnDc2; replEvents = @($events).Count
} | ConvertTo-Json | Set-Content "$out\capture.json" -Encoding utf8
Write-Log "Saved to $out ($(@($events).Count) replication events; rowan on DC02: $rowanOnDc2)"
