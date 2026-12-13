<#
.SYNOPSIS
  Installs HoneyDew as a Windows scheduled task.
.DESCRIPTION
  The task starts at boot under SYSTEM and keeps the console application
  running without a logged-in user. Use honeydew.exe --config to test the
  configuration before installing.
.PARAMETER InstallDir
  Target directory. Defaults to C:\ProgramData\HoneyDew.
.PARAMETER Binary
  Path to honeydew.exe. Defaults to build-win\honeydew.exe or build\honeydew.exe.
.PARAMETER Uninstall
  Remove the task, firewall rules and optionally the data directory.
#>
param(
  [string]$InstallDir = "$env:ProgramData\HoneyDew",
  [string]$Binary = "",
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$TaskName = "HoneyDew"
$FirewallGroup = "HoneyDew"

if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Run this script from an elevated PowerShell session."
}

if ($Uninstall) {
  Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
  Get-NetFirewallRule -Group $FirewallGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Write-Host "HoneyDew task and firewall rules removed. Data remains in $InstallDir."
  return
}

$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not $Binary) {
  $candidates = @(
    (Join-Path $PSScriptRoot "bin\honeydew.exe"),
    (Join-Path $repo "build-win\honeydew.exe"),
    (Join-Path $repo "build\honeydew.exe"),
    (Join-Path $PSScriptRoot "honeydew.exe")
  )
  $Binary = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $Binary -or -not (Test-Path $Binary)) {
  throw "honeydew.exe not found. Build it first or pass -Binary."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$targetBinary = Join-Path $InstallDir "honeydew.exe"
Copy-Item -Force $Binary $targetBinary

$configPath = Join-Path $InstallDir "honeydew.json"
if (-not (Test-Path $configPath)) {
  $samples = @(
    (Join-Path $repo "config\honeydew.json"),
    (Join-Path $PSScriptRoot "etc\honeydew\honeydew.json"),
    (Join-Path $PSScriptRoot "config\honeydew.json")
  )
  $sample = $samples | Where-Object { Test-Path $_ } | Select-Object -First 1
  if ($sample) {
    Copy-Item $sample $configPath
  } else {
    throw "Sample configuration not found"
  }
}

# Block execution from writable locations used by malware.
$acl = Get-Acl $InstallDir
$acl.SetAccessRuleProtection($true, $false)
$system = New-Object System.Security.AccessControl.FileSystemAccessRule("SYSTEM", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
$admins = New-Object System.Security.AccessControl.FileSystemAccessRule("BUILTIN\Administrators", "FullControl", "ContainerInherit,ObjectInherit", "None", "Allow")
$acl.AddAccessRule($system)
$acl.AddAccessRule($admins)
Set-Acl -Path $InstallDir -AclObject $acl

$action = New-ScheduledTaskAction -Execute $targetBinary -Argument "--config `"$configPath`" --foreground" -WorkingDirectory $InstallDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

# Firewall rules for the development ports. Edit this list when you change
# the configuration. Production ports below 1024 require an elevated context.
$ports = @(8080,2222,2121,2323,2525,1100,1430,13306,16379,15432,18812,5901,11080,11883,11433,14450,21211,9200)
foreach ($port in $ports) {
  if (-not (Get-NetFirewallRule -DisplayName "HoneyDew TCP $port" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "HoneyDew TCP $port" -Group $FirewallGroup -Direction Inbound -Action Allow -Protocol TCP -LocalPort $port | Out-Null
  }
}
$udpPorts = @(5354,15060,11161,11123,16969)
foreach ($port in $udpPorts) {
  if (-not (Get-NetFirewallRule -DisplayName "HoneyDew UDP $port" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "HoneyDew UDP $port" -Group $FirewallGroup -Direction Inbound -Action Allow -Protocol UDP -LocalPort $port | Out-Null
  }
}

Write-Host "HoneyDew installed as scheduled task '$TaskName'."
Write-Host "Binary: $targetBinary"
Write-Host "Config: $configPath"
Write-Host "Logs:   audit JSONL under $InstallDir\logs\audit"
Write-Host "Remove: .\install.ps1 -Uninstall"
