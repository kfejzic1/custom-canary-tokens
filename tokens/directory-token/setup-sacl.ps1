#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Enables SMB share auditing and configures a SACL on the honeypot directory.

.DESCRIPTION
    Step 1 of the directory-based canary token setup.
    - Enables the "File Share" audit subcategory via auditpol.
    - Applies a System Access Control List (SACL) to the target folder so that
      any successful access (e.g. smbclient enumeration) is recorded as
      Windows Security Event ID 5140.

.PARAMETER HoneypotFolder
    Absolute path to the shared honeypot folder (e.g. C:\Shares\api-keys).

.EXAMPLE
    .\setup-sacl.ps1 -HoneypotFolder "C:\Shares\api-keys"
#>

param(
    [Parameter(Mandatory)]
    [string]$HoneypotFolder
)

if (-not (Test-Path $HoneypotFolder)) {
    Write-Error "Folder not found: $HoneypotFolder"
    exit 1
}

# Enable File Share auditing (logs Event ID 5140 on share access)
Write-Host "[*] Enabling File Share audit policy..."
auditpol /set /subcategory:"File Share" /success:enable | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Error "auditpol failed. Make sure you are running as Administrator."
    exit 1
}

# Apply SACL: audit successful ReadAndExecute by Everyone (captures directory listing)
Write-Host "[*] Applying SACL to: $HoneypotFolder"

$identity    = 'Everyone'
$rights      = [System.Security.AccessControl.FileSystemRights]::ReadAndExecute
$inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
               [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$propagation = [System.Security.AccessControl.PropagationFlags]::None
$auditType   = [System.Security.AccessControl.AuditFlags]::Success

$acl       = Get-Acl -Path $HoneypotFolder
$auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule(
    $identity, $rights, $inheritance, $propagation, $auditType
)
$acl.AddAuditRule($auditRule)
Set-Acl -Path $HoneypotFolder -AclObject $acl

Write-Host "[+] SACL applied successfully."
Write-Host "[+] Directory token setup complete."
Write-Host "    Next: schedule monitor.ps1 as a task every 5 minutes."
