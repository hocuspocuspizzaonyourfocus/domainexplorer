<#
  Adds DC02 (192.168.50.11) as a replica domain controller in forest corp.lab, hands-off.
  Reuses Lab.psm1 and the same credentials as Build-Lab.ps1. Safe to re-run: finished steps are skipped.

    .\Add-ReplicaDC.ps1                 # create VM, install Windows, promote as a replica DC
    .\Add-ReplicaDC.ps1 -Phase Install  # create the VM and install Windows only
    .\Add-ReplicaDC.ps1 -Phase Promote  # promote an already-installed DC02

  A second DC lets us capture AD replication (MS-DRSR / DRSUAPI) between DC01 and DC02.
  Credentials: $HOME\lab-guest.cred (guest Administrator = CORP\Administrator), $HOME\lab-dsrm.cred (DSRM).
  No password is printed, logged or kept in a file except the short-lived answer disc.
#>
param([ValidateSet('All', 'Install', 'Promote')][string]$Phase = 'All')
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\Lab.psm1" -Force

$root = 'C:\HyperV\domain-explorer'
New-Item -ItemType Directory -Force "$root\run" | Out-Null
Start-Transcript -Path ("$root\run\replica-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date)) | Out-Null

$guest       = Import-Clixml "$HOME\lab-guest.cred"
$domainAdmin = New-Object pscredential ('CORP\Administrator', $guest.Password)
$serverIso   = (Get-ChildItem "$root\ISOs\*SERVER_EVAL*.iso" | Select-Object -First 1).FullName

$Name  = 'DC02'
$Ip    = '192.168.50.11'
$Index = 2                       # Server 2025 Standard (Desktop Experience)
$Dc01  = '192.168.50.10'

$netCfg = {
  param($ip, $dns)
  $a = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
  Set-NetIPInterface -InterfaceIndex $a.ifIndex -Dhcp Disabled
  Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object IPAddress -ne $ip | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
  if (-not (Get-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $ip -ErrorAction SilentlyContinue)) {
    Get-NetRoute -InterfaceIndex $a.ifIndex -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceIndex $a.ifIndex -IPAddress $ip -PrefixLength 24 -DefaultGateway 192.168.50.1 | Out-Null
  }
  Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $dns
  Set-NetConnectionProfile -InterfaceIndex $a.ifIndex -NetworkCategory Private -ErrorAction SilentlyContinue
  "$env:COMPUTERNAME ip=$ip dns=$($dns -join ',')"
}

function Invoke-Guest([string]$Name, [pscredential]$Cred, [scriptblock]$Script, [object[]]$ArgList = @()) {
  # Retries only when the PowerShell Direct session itself fails to open; errors from the script are not retried.
  for ($i = 1; ; $i++) {
    try { return Invoke-Command -VMName $Name -Credential $Cred -ScriptBlock $Script -ArgumentList $ArgList -ErrorAction Stop }
    catch [System.Management.Automation.Remoting.PSRemotingTransportException], [System.Management.Automation.Remoting.PSDirectException] {
      if ($i -ge 4) { throw }
      Write-Log "PowerShell Direct to $Name failed to open ($($_.Exception.Message)); retry $i"
      Start-Sleep 15
    }
  }
}

function Get-GeneratedCred([string]$File, [string]$UserName) {
  if (-not (Test-Path $File)) {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+=-_'
    $bytes = New-Object byte[] 20; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $ss = New-Object Security.SecureString
    foreach ($b in $bytes) { $ss.AppendChar($chars[$b % $chars.Length]) }
    foreach ($ch in 'Aa7!'.ToCharArray()) { $ss.AppendChar($ch) }
    $ss.MakeReadOnly()
    New-Object pscredential ($UserName, $ss) | Export-Clixml $File
    Write-Log "Generated a password into $File"
  }
  Import-Clixml $File
}

try {
  # ---------------------------------------------------------------- Install
  if ($Phase -in 'All', 'Install') {
    if (-not (Get-VM -Name $Name -ErrorAction SilentlyContinue)) {
      $ans = New-AnswerIso -ComputerName $Name -ImageIndex $Index -Credential $guest
      New-LabVM -Name $Name -OsIso $serverIso -AnswerIso $ans | Out-Null
      Write-Log "$Name created"
    } else { Write-Log "$Name exists, not re-created" }

    if ((Get-VM $Name).State -ne 'Running' -and (Get-VMDvdDrive -VMName $Name | Where-Object Path)) {
      Start-VM $Name; Write-Log "$Name started, answering the boot-from-DVD prompt"
      Send-VMBootKeys -Name $Name
    }
    Write-Log "Waiting for Windows setup to finish on $Name..."
    $n = Wait-VMDirect -Name $Name -Credential $guest -TimeoutMinutes 90
    Write-Log "$Name installed (guest reports $n)"
    Get-VMDvdDrive -VMName $Name | Where-Object Path -like '*\answer\*' | Remove-VMDvdDrive
    Get-VMDvdDrive -VMName $Name | Set-VMDvdDrive -Path $null
    Set-VMFirmware -VMName $Name -FirstBootDevice (Get-VMHardDiskDrive -VMName $Name | Select-Object -First 1)
    Remove-AnswerIso $Name
    Write-Log "$Name ISOs ejected, answer disc deleted"
  }

  # ---------------------------------------------------------------- Promote
  if ($Phase -in 'All', 'Promote') {
    $isDc = $false
    try { $isDc = [bool](Invoke-Guest $Name $domainAdmin { (Get-ADDomainController -Identity $env:COMPUTERNAME -ErrorAction Stop).Domain }) } catch { }
    if (-not $isDc) {
      # DNS must point at DC01 so DC02 can find the domain before it joins the replica set.
      Write-Log (Invoke-Guest $Name $guest $netCfg @($Ip, @($Dc01)))
      Invoke-Guest $Name $guest {
        for ($i = 0; $i -lt 30; $i++) {
          try { Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.corp.lab -DnsOnly -ErrorAction Stop | Out-Null; return 'DC locator record resolves' } catch { Start-Sleep 4 }
        }
        throw 'corp.lab DC locator record never resolved'
      } | ForEach-Object { Write-Log "${Name}: $_" }

      Invoke-Guest $Name $guest { Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Select-Object -ExpandProperty ExitCode } | ForEach-Object { Write-Log "$Name AD DS feature: $_" }

      $dsrm = Get-GeneratedCred "$HOME\lab-dsrm.cred" 'DSRM'
      Write-Log "Promoting $Name as a replica domain controller in corp.lab (initial replication takes several minutes)"
      Invoke-Guest $Name $guest {
        param($dsrm, $cred)
        Import-Module ADDSDeployment
        $r = Install-ADDSDomainController -DomainName corp.lab -InstallDns -Credential $cred `
               -SafeModeAdministratorPassword $dsrm -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
        "$($r.Status): $($r.Message)"
      } @($dsrm.Password, $domainAdmin) | ForEach-Object { Write-Log "${Name}: $_" }

      # A promoted-but-not-restarted DC refuses the local Administrator, so restart it from the host.
      Stop-VM -Name $Name -Confirm:$false; Start-VM -Name $Name
      Start-Sleep 60
      $d = Wait-VMDirect -Name $Name -Credential $domainAdmin -TimeoutMinutes 40 -Test { (Get-ADDomainController -Identity $env:COMPUTERNAME).Domain }
      Write-Log "$Name is a domain controller for $d"
      # Point DNS at itself first, DC01 second, now that it hosts an AD-integrated replica.
      Invoke-Guest $Name $domainAdmin $netCfg @($Ip, @('127.0.0.1', $Dc01)) | ForEach-Object { Write-Log $_ }
    } else { Write-Log "$Name already a domain controller" }

    # Verify the replica is healthy and replicating with DC01.
    Invoke-Guest $Name $domainAdmin {
      $dcs = (Get-ADDomainController -Filter *).Name -join ', '
      $repl = repadmin /showrepl $env:COMPUTERNAME /csv | ConvertFrom-Csv |
        Where-Object { $_.'Number of Failures' -ne $null } |
        Select-Object 'Source DSA', 'Naming Context', 'Number of Failures' | Format-Table -AutoSize | Out-String
      "DCs in domain: $dcs`n$repl"
    } | ForEach-Object { Write-Log "$Name repl: $_" }

    Checkpoint-VM -Name $Name -SnapshotName 'replica-ready' -ErrorAction SilentlyContinue
    Write-Log "$Name checkpoint 'replica-ready' taken"
  }
  Write-Log 'Add-ReplicaDC finished'
} catch {
  Write-Log "FAILED: $($_.Exception.Message)"
  throw
} finally {
  Stop-Transcript | Out-Null
}
