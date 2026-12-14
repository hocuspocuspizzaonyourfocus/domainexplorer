# domain-explorer lab helpers. Runs as the user's own account, which is in Hyper-V Administrators (no elevation).
# Credentials come in as PSCredential objects only. Nothing here prints or logs a password.

$script:LabRoot  = 'C:\HyperV\domain-explorer'
$script:SwitchId = 'ddbb56bf-1046-47b0-8644-f211afc21bbb'   # the Internal DomainExplorer switch
$script:V2       = 'root\virtualization\v2'

function Write-Log([string]$Message) { "{0:HH:mm:ss}  {1}" -f (Get-Date), $Message | Write-Host }

if (-not ('LabIsoWriter' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices.ComTypes;
public static class LabIsoWriter {
  public static void Write(string path, object stream, int blockSize, int totalBlocks) {
    IStream s = (IStream)stream;
    byte[] buf = new byte[blockSize];
    using (FileStream o = File.Create(path)) {
      while (totalBlocks-- > 0) { s.Read(buf, blockSize, IntPtr.Zero); o.Write(buf, 0, blockSize); }
    }
  }
}
'@
}

function New-IsoFromFolder {
  param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Path, [string]$Label = 'ANSWER')
  $fsi = New-Object -ComObject IMAPI2FS.MsftFileSystemImage
  $fsi.FileSystemsToCreate = 3   # ISO9660 + Joliet
  $fsi.VolumeName = $Label
  $fsi.Root.AddTree($Source, $false)
  $img = $fsi.CreateResultImage()
  [LabIsoWriter]::Write($Path, $img.ImageStream, $img.BlockSize, $img.TotalBlocks)
}

function Get-UnattendXml {
  param([string]$ComputerName, [int]$ImageIndex, [string]$ProductKey, [switch]$Client, [string]$EncodedPassword)
  $c = 'processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS"'
  $tz = 'AUS Eastern Standard Time'
  $locale = '<InputLocale>0c09:00000409</InputLocale><SystemLocale>en-AU</SystemLocale><UILanguage>en-US</UILanguage><UserLocale>en-AU</UserLocale>'
  $pk = if ($ProductKey) { "<ProductKey><Key>$ProductKey</Key><WillShowUI>OnError</WillShowUI></ProductKey>" } else { '' }
  # Windows 11 setup checks for a TPM; the vTPM normally satisfies it, this only stops setup halting if it is missing.
  $peRun = if ($Client) { '<RunSynchronous><RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>reg add HKLM\SYSTEM\Setup\LabConfig /v BypassTPMCheck /t REG_DWORD /d 1 /f</Path></RunSynchronousCommand></RunSynchronous>' } else { '' }
@"
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend" xmlns:wcm="http://schemas.microsoft.com/WMIConfig/2002/State">
  <settings pass="windowsPE">
    <component name="Microsoft-Windows-International-Core-WinPE" $c>
      <SetupUILanguage><UILanguage>en-US</UILanguage></SetupUILanguage>
      $locale
    </component>
    <component name="Microsoft-Windows-Setup" $c>
      $peRun
      <DiskConfiguration>
        <Disk wcm:action="add">
          <DiskID>0</DiskID><WillWipeDisk>true</WillWipeDisk>
          <CreatePartitions>
            <CreatePartition wcm:action="add"><Order>1</Order><Type>EFI</Type><Size>260</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>2</Order><Type>MSR</Type><Size>16</Size></CreatePartition>
            <CreatePartition wcm:action="add"><Order>3</Order><Type>Primary</Type><Extend>true</Extend></CreatePartition>
          </CreatePartitions>
          <ModifyPartitions>
            <ModifyPartition wcm:action="add"><Order>1</Order><PartitionID>1</PartitionID><Format>FAT32</Format><Label>System</Label></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>2</Order><PartitionID>2</PartitionID></ModifyPartition>
            <ModifyPartition wcm:action="add"><Order>3</Order><PartitionID>3</PartitionID><Format>NTFS</Format><Label>Windows</Label><Letter>C</Letter></ModifyPartition>
          </ModifyPartitions>
        </Disk>
      </DiskConfiguration>
      <ImageInstall><OSImage>
        <InstallFrom><MetaData wcm:action="add"><Key>/IMAGE/INDEX</Key><Value>$ImageIndex</Value></MetaData></InstallFrom>
        <InstallTo><DiskID>0</DiskID><PartitionID>3</PartitionID></InstallTo>
      </OSImage></ImageInstall>
      <UserData><AcceptEula>true</AcceptEula><FullName>Lab</FullName><Organization>domain-explorer</Organization>$pk</UserData>
    </component>
  </settings>
  <settings pass="specialize">
    <component name="Microsoft-Windows-Shell-Setup" $c>
      <ComputerName>$ComputerName</ComputerName><TimeZone>$tz</TimeZone>
    </component>
    <component name="Microsoft-Windows-Deployment" $c>
      <RunSynchronous><RunSynchronousCommand wcm:action="add"><Order>1</Order><Path>net user Administrator /active:yes</Path></RunSynchronousCommand></RunSynchronous>
    </component>
  </settings>
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-International-Core" $c>
      $locale
    </component>
    <component name="Microsoft-Windows-Shell-Setup" $c>
      <OOBE>
        <HideEULAPage>true</HideEULAPage><HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
        <HideOnlineAccountScreens>true</HideOnlineAccountScreens><HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
        <HideLocalAccountScreen>true</HideLocalAccountScreen><ProtectYourPC>3</ProtectYourPC>
      </OOBE>
      <UserAccounts><AdministratorPassword><Value>$EncodedPassword</Value><PlainText>false</PlainText></AdministratorPassword></UserAccounts>
      <TimeZone>$tz</TimeZone>
    </component>
  </settings>
</unattend>
"@
}

function New-AnswerIso {
  # Builds a one-file answer disc. The password exists in clear only in memory here; the XML is written,
  # packed into the ISO and deleted at once. Remove the ISO after setup (Remove-AnswerIso).
  param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][int]$ImageIndex,
        [Parameter(Mandatory)][pscredential]$Credential, [string]$ProductKey, [switch]$Client)
  $outDir = Join-Path $script:LabRoot 'ISOs\answer'; New-Item -ItemType Directory -Force $outDir | Out-Null
  $tmp = Join-Path $script:LabRoot "run\answer-$ComputerName"; New-Item -ItemType Directory -Force $tmp | Out-Null
  $iso = Join-Path $outDir "answer-$ComputerName.iso"
  try {
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Credential.GetNetworkCredential().Password + 'AdministratorPassword'))
    $xml = Get-UnattendXml -ComputerName $ComputerName -ImageIndex $ImageIndex -ProductKey $ProductKey -Client:$Client -EncodedPassword $enc
    [IO.File]::WriteAllText((Join-Path $tmp 'autounattend.xml'), $xml, (New-Object Text.UTF8Encoding $false))
    Remove-Variable enc, xml
    if (Test-Path $iso) { Remove-Item $iso -Force }
    New-IsoFromFolder -Source $tmp -Path $iso -Label "ANS_$ComputerName"
  } finally { Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue }
  $iso
}

function Remove-AnswerIso([string]$ComputerName) {
  Remove-Item (Join-Path $script:LabRoot "ISOs\answer\answer-$ComputerName.iso") -Force -ErrorAction SilentlyContinue
}

function Get-LabSwitch { Get-VMSwitch | Where-Object { $_.Id -eq $script:SwitchId } }

function New-LabVM {
  param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$OsIso, [Parameter(Mandatory)][string]$AnswerIso,
        [long]$MemoryBytes = 4GB, [int]$Cpu = 2, [long]$DiskBytes = 64GB, [switch]$Tpm)
  $vm = New-VM -Name $Name -Generation 2 -MemoryStartupBytes $MemoryBytes -Path "$script:LabRoot\VMs" `
        -NewVHDPath "$script:LabRoot\VHDs\$Name.vhdx" -NewVHDSizeBytes $DiskBytes -ErrorAction Stop
  Set-VMMemory -VMName $Name -DynamicMemoryEnabled $false
  Set-VMProcessor -VMName $Name -Count $Cpu
  Set-VM -Name $Name -AutomaticCheckpointsEnabled $false -CheckpointType Production
  Get-VMNetworkAdapter -VMName $Name | Connect-VMNetworkAdapter -VMSwitch (Get-LabSwitch)
  Get-VMNetworkAdapter -VMName $Name | Set-VMNetworkAdapter -PortMirroring Source
  Enable-VMIntegrationService -VMName $Name -Name 'Guest Service Interface'
  $os = Add-VMDvdDrive -VMName $Name -Path $OsIso -Passthru
  Add-VMDvdDrive -VMName $Name -Path $AnswerIso
  Set-VMFirmware -VMName $Name -FirstBootDevice $os
  if ($Tpm) {
    try { Set-VMKeyProtector -VMName $Name -NewLocalKeyProtector -ErrorAction Stop; Enable-VMTPM -VMName $Name -ErrorAction Stop; Write-Log "$Name vTPM enabled" }
    catch { Write-Log "$Name vTPM not enabled ($($_.Exception.Message)); setup continues via the TPM-check bypass" }
  }
  $vm
}

function Send-VMBootKeys {
  # Presses Enter for a while so Gen 2 firmware's "Press any key to boot from CD or DVD" is answered.
  param([string]$Name, [int]$Seconds = 45)
  $sys = Get-CimInstance -Namespace $script:V2 -ClassName Msvm_ComputerSystem -Filter "ElementName='$Name'"
  $end = (Get-Date).AddSeconds($Seconds); $kb = $null
  while ((Get-Date) -lt $end) {
    if (-not $kb) { $kb = Get-CimAssociatedInstance -InputObject $sys -ResultClassName Msvm_Keyboard -ErrorAction SilentlyContinue }
    if ($kb) { Invoke-CimMethod -InputObject $kb -MethodName TypeKey -Arguments @{ keyCode = [uint32]13 } -ErrorAction SilentlyContinue | Out-Null }
    Start-Sleep -Milliseconds 400
  }
}

function Wait-VMDirect {
  # Waits until PowerShell Direct works with the given credential, then returns the test's result.
  param([string]$Name, [pscredential]$Credential, [int]$TimeoutMinutes = 75, [scriptblock]$Test = { $env:COMPUTERNAME })
  $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
  while ((Get-Date) -lt $deadline) {
    try { return Invoke-Command -VMName $Name -Credential $Credential -ScriptBlock $Test -ErrorAction Stop } catch { Start-Sleep 20 }
  }
  throw "Timed out after $TimeoutMinutes min waiting for PowerShell Direct on $Name"
}

function Save-VMScreen {
  # Writes a PNG of the VM's console (for diagnosing a stalled unattended setup without signing in).
  param([string]$Name, [string]$Path = (Join-Path $script:LabRoot "run\screen-$Name.png"))
  Add-Type -AssemblyName System.Drawing
  $svc = Get-CimInstance -Namespace $script:V2 -ClassName Msvm_VirtualSystemManagementService
  $sys = Get-CimInstance -Namespace $script:V2 -ClassName Msvm_ComputerSystem -Filter "ElementName='$Name'"
  $set = Get-CimAssociatedInstance -InputObject $sys -ResultClassName Msvm_VirtualSystemSettingData |
         Where-Object VirtualSystemType -eq 'Microsoft:Hyper-V:System:Realized'
  $w = 1024; $h = 768
  $r = Invoke-CimMethod -InputObject $svc -MethodName GetVirtualSystemThumbnailImage -Arguments @{ TargetSystem = $set; WidthPixels = [uint16]$w; HeightPixels = [uint16]$h }
  $bmp = New-Object Drawing.Bitmap $w, $h, ([Drawing.Imaging.PixelFormat]::Format16bppRgb565)
  $d = $bmp.LockBits((New-Object Drawing.Rectangle 0, 0, $w, $h), 'WriteOnly', $bmp.PixelFormat)
  [Runtime.InteropServices.Marshal]::Copy([byte[]]$r.ImageData, 0, $d.Scan0, [Math]::Min($r.ImageData.Length, $d.Stride * $h))
  $bmp.UnlockBits($d); $bmp.Save($Path, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
  $Path
}

Export-ModuleMember -Function Write-Log, New-AnswerIso, Remove-AnswerIso, Get-LabSwitch, New-LabVM, Send-VMBootKeys, Wait-VMDirect, Save-VMScreen
