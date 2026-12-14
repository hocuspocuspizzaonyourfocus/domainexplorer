<#
  Builds the domain-explorer lab hands-off: DC01, FS01, WS01 on the DomainExplorer switch, forest corp.lab.
  Run as the user's own (non-elevated) account, which is in Hyper-V Administrators. Safe to re-run: finished steps are skipped.

    .\Build-Lab.ps1                 # everything
    .\Build-Lab.ps1 -Phase Install  # create VMs and install Windows only
    .\Build-Lab.ps1 -Phase Domain   # network, forest, joins, alice

  Credentials: $HOME\lab-guest.cred (guest Administrator, DPAPI). CORP\alice's generated password goes to
  $HOME\lab-alice.cred (DPAPI). No password is printed, logged or kept in a file except the short-lived answer discs.
#>
param([ValidateSet('All', 'Install', 'Domain')][string]$Phase = 'All')
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\Lab.psm1" -Force

$root = 'C:\HyperV\domain-explorer'
New-Item -ItemType Directory -Force "$root\run" | Out-Null
Start-Transcript -Path ("$root\run\build-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date)) | Out-Null

$guest       = Import-Clixml "$HOME\lab-guest.cred"
$domainAdmin = New-Object pscredential ('CORP\Administrator', $guest.Password)
$serverIso   = (Get-ChildItem "$root\ISOs\*SERVER_EVAL*.iso" | Select-Object -First 1).FullName
$clientIso   = (Get-ChildItem "$root\ISOs\Windows11_Client*.iso" | Select-Object -First 1).FullName
$hostDns     = @('192.168.10.98', '8.8.8.8')   # host's resolvers, used as DC01 forwarders while NAT is on

$lab = @(
  @{ Name = 'DC01'; Iso = $serverIso; Index = 2; Ip = '192.168.50.10' }   # Server 2025 Standard (Desktop Experience)
  @{ Name = 'FS01'; Iso = $serverIso; Index = 2; Ip = '192.168.50.20' }
  @{ Name = 'WS01'; Iso = $clientIso; Index = 6; Ip = '192.168.50.50'; Client = $true; Key = 'VK7JG-NPHTM-C97JM-9MPGT-3V66T' }  # Windows 11 Pro, generic install key
)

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

function Get-GeneratedCred([string]$File, [string]$UserName) {
  # Random 24-char password that meets AD complexity, kept only as DPAPI in $File. Never printed.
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

try {
  # ---------------------------------------------------------------- Install
  if ($Phase -in 'All', 'Install') {
    try { Set-VMNetworkAdapter -ManagementOS -Name DomainExplorer -PortMirroring Destination; Write-Log 'Host vNIC set as mirroring destination' }
    catch { Write-Log "Host mirroring destination not set: $($_.Exception.Message)" }

    foreach ($v in $lab) {
      if (Get-VM -Name $v.Name -ErrorAction SilentlyContinue) { Write-Log "$($v.Name) exists, not re-created"; continue }
      $ans = New-AnswerIso -ComputerName $v.Name -ImageIndex $v.Index -Credential $guest -ProductKey $v.Key -Client:([bool]$v.Client)
      New-LabVM -Name $v.Name -OsIso $v.Iso -AnswerIso $ans -Tpm:([bool]$v.Client) | Out-Null
      Write-Log "$($v.Name) created"
    }
    foreach ($v in $lab) {
      if ((Get-VM $v.Name).State -ne 'Running' -and (Get-VMDvdDrive -VMName $v.Name | Where-Object Path)) {
        Start-VM $v.Name; Write-Log "$($v.Name) started, answering the boot-from-DVD prompt"
        Send-VMBootKeys -Name $v.Name
      }
    }
    foreach ($v in $lab) {
      Write-Log "Waiting for Windows setup to finish on $($v.Name)..."
      $n = Wait-VMDirect -Name $v.Name -Credential $guest -TimeoutMinutes 90
      Write-Log "$($v.Name) installed (guest reports $n)"
      Get-VMDvdDrive -VMName $v.Name | Where-Object Path -like '*\answer\*' | Remove-VMDvdDrive
      Get-VMDvdDrive -VMName $v.Name | Set-VMDvdDrive -Path $null
      Set-VMFirmware -VMName $v.Name -FirstBootDevice (Get-VMHardDiskDrive -VMName $v.Name | Select-Object -First 1)
      Remove-AnswerIso $v.Name
      Write-Log "$($v.Name) ISOs ejected, answer disc deleted"
    }
  }

  # ---------------------------------------------------------------- Domain
  if ($Phase -in 'All', 'Domain') {
    # DC01: static IP, AD DS, forest
    $isDc = $false
    try { $isDc = [bool](Invoke-Guest DC01 $domainAdmin { (Get-ADDomain).DNSRoot } ) } catch { }
    if (-not $isDc) {
      Write-Log (Invoke-Guest DC01 $guest $netCfg @('192.168.50.10', $hostDns))
      Invoke-Guest DC01 $guest { Install-WindowsFeature AD-Domain-Services -IncludeManagementTools | Select-Object -ExpandProperty ExitCode } | ForEach-Object { Write-Log "DC01 AD DS feature: $_" }
      $dsrm = Get-GeneratedCred "$HOME\lab-dsrm.cred" 'DSRM'
      Write-Log 'Promoting DC01 to forest corp.lab (takes several minutes)'
      Invoke-Guest DC01 $guest {
        param($dsrm)
        Import-Module ADDSDeployment
        $r = Install-ADDSForest -DomainName corp.lab -DomainNetbiosName CORP -InstallDns -SafeModeAdministratorPassword $dsrm `
               -NoRebootOnCompletion -Force -WarningAction SilentlyContinue
        "$($r.Status): $($r.Message)"
      } @($dsrm.Password) | ForEach-Object { Write-Log "DC01: $_" }
      # A promoted-but-not-restarted DC refuses the local Administrator, so restart it from the host
      # (graceful shutdown through the integration service, then start).
      Stop-VM -Name DC01 -Confirm:$false; Start-VM -Name DC01
      Start-Sleep 60
      $d = Wait-VMDirect -Name DC01 -Credential $domainAdmin -TimeoutMinutes 40 -Test { (Get-ADDomain).DNSRoot }
      Write-Log "DC01 is a domain controller for $d"
    } else { Write-Log 'DC01 already a domain controller' }

    Invoke-Guest DC01 $domainAdmin {
      param($fwd)
      $have = (Get-DnsServerForwarder).IPAddress.IPAddressToString
      $fwd | Where-Object { $_ -notin $have } | ForEach-Object { Add-DnsServerForwarder -IPAddress $_ }
      "forwarders: $((Get-DnsServerForwarder).IPAddress.IPAddressToString -join ', ')"
    } @(, $hostDns) | ForEach-Object { Write-Log "DC01 $_" }

    # alice: password generated here, stored only as DPAPI in $HOME\lab-alice.cred
    $alice = Get-GeneratedCred "$HOME\lab-alice.cred" 'CORP\alice'
    Invoke-Guest DC01 $domainAdmin {
      param($pw)
      if (Get-ADUser -Filter "SamAccountName -eq 'alice'") { 'alice already exists' }
      else { New-ADUser -Name alice -SamAccountName alice -UserPrincipalName alice@corp.lab -AccountPassword $pw -Enabled $true -PasswordNeverExpires $true; 'alice created' }
    } @($alice.Password) | ForEach-Object { Write-Log "DC01: $_" }

    # Members: static IP pointing at DC01, then join
    foreach ($v in $lab | Where-Object Name -ne 'DC01') {
      $joined = $false
      try { $joined = Invoke-Guest $v.Name $guest { (Get-CimInstance Win32_ComputerSystem).Domain -eq 'corp.lab' } } catch { }
      if ($joined) { Write-Log "$($v.Name) already joined"; continue }
      Write-Log (Invoke-Guest $v.Name $guest $netCfg @($v.Ip, @('192.168.50.10')))
      Invoke-Guest $v.Name $guest {
        # The new address needs a moment; join only once the DC locator record resolves.
        for ($i = 0; $i -lt 30; $i++) {
          try { Resolve-DnsName -Type SRV _ldap._tcp.dc._msdcs.corp.lab -DnsOnly -ErrorAction Stop | Out-Null; return 'DC locator record resolves' } catch { Start-Sleep 4 }
        }
        throw 'corp.lab DC locator record never resolved'
      } | ForEach-Object { Write-Log "$($v.Name): $_" }
      Invoke-Guest $v.Name $guest {
        param($cred)
        Add-Computer -DomainName corp.lab -Credential $cred -Force -WarningAction SilentlyContinue
        'joined corp.lab, restarting'
      } @($domainAdmin) | ForEach-Object { Write-Log "$($v.Name): $_" }
      # After a join the guest refuses the local Administrator until it restarts, so restart from the host.
      Stop-VM -Name $v.Name -Confirm:$false; Start-VM -Name $v.Name
      Start-Sleep 45
      $dom = Wait-VMDirect -Name $v.Name -Credential $domainAdmin -TimeoutMinutes 20 -Test { (Get-CimInstance Win32_ComputerSystem).Domain }
      Write-Log "$($v.Name) is a member of $dom"
    }

    # Summary
    foreach ($v in $lab) {
      $s = Invoke-Guest $v.Name $domainAdmin {
        $os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem
        $ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -like '192.168.50.*').IPAddress
        "{0} | {1} build {2} | domain {3} | ip {4}" -f $env:COMPUTERNAME, $os.Caption, $os.BuildNumber, $cs.Domain, $ip
      }
      Write-Log "SUMMARY $s"
    }
  }
  Write-Log 'Build-Lab finished'
} catch {
  Write-Log "FAILED: $($_.Exception.Message)"
  throw
} finally {
  Stop-Transcript | Out-Null
}
