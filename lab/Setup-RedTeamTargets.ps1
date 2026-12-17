<#
  Create the two deliberately-weak target accounts the red-team lessons attack, hands-off and idempotent.

    svc-asrep - "Do not require Kerberos pre-authentication" set  -> AS-REP roastable
    svc-sql   - has an SPN (MSSQLSvc/svc-sql.corp.lab:1433)        -> Kerberoastable

  Both are set to RC4-HMAC only (msDS-SupportedEncryptionTypes = 4), the weak-crypto misconfiguration the
  attacks lean on, so each roastable blob is an $krb5...$23$ hash.

  Passwords are read from DPAPI cred files in $HOME (lab-svcasrep.cred, lab-svcsql.cred); nothing here
  contains a password. They are classic weak service-account passwords, present in the crack wordlist, so
  the lessons' offline crack genuinely succeeds. Lab-only throwaway accounts.

  .\Setup-RedTeamTargets.ps1
#>
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\Lab.psm1" -Force

$guest = Import-Clixml "$HOME\lab-guest.cred"
$da    = New-Object pscredential ('CORP\Administrator', $guest.Password)
$asrep = Import-Clixml "$HOME\lab-svcasrep.cred"
$sql   = Import-Clixml "$HOME\lab-svcsql.cred"

Invoke-Command -VMName DC01 -Credential $da -ScriptBlock {
  param($asrepPw, $sqlPw)
  Import-Module ActiveDirectory

  if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc-asrep'")) {
    New-ADUser -Name 'svc-asrep' -SamAccountName 'svc-asrep' -UserPrincipalName 'svc-asrep@corp.lab' `
      -AccountPassword $asrepPw -Enabled $true -PasswordNeverExpires $true
  } else { Set-ADAccountPassword -Identity svc-asrep -NewPassword $asrepPw -Reset }
  Set-ADAccountControl -Identity svc-asrep -DoesNotRequirePreAuth $true
  Set-ADUser svc-asrep -Replace @{ 'msDS-SupportedEncryptionTypes' = 4 }

  if (-not (Get-ADUser -Filter "SamAccountName -eq 'svc-sql'")) {
    New-ADUser -Name 'svc-sql' -SamAccountName 'svc-sql' -UserPrincipalName 'svc-sql@corp.lab' `
      -AccountPassword $sqlPw -Enabled $true -PasswordNeverExpires $true -ServicePrincipalNames @('MSSQLSvc/svc-sql.corp.lab:1433')
  } else {
    Set-ADAccountPassword -Identity svc-sql -NewPassword $sqlPw -Reset
    Set-ADUser svc-sql -ServicePrincipalNames @{ Replace = @('MSSQLSvc/svc-sql.corp.lab:1433') }
  }
  Set-ADUser svc-sql -Replace @{ 'msDS-SupportedEncryptionTypes' = 4 }

  'Targets:'
  Get-ADUser svc-asrep -Properties DoesNotRequirePreAuth, msDS-SupportedEncryptionTypes |
    Select-Object SamAccountName, DoesNotRequirePreAuth, msDS-SupportedEncryptionTypes | Format-List | Out-String
  Get-ADUser svc-sql -Properties servicePrincipalName, msDS-SupportedEncryptionTypes |
    Select-Object SamAccountName, @{n = 'SPN'; e = { $_.servicePrincipalName -join ',' } }, msDS-SupportedEncryptionTypes | Format-List | Out-String
} -ArgumentList $asrep.Password, $sql.Password | ForEach-Object { Write-Log $_ }
