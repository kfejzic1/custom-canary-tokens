#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Enables file-system auditing and configures a SACL on the honeypot file.

.DESCRIPTION
    Step 1 of the file-based canary token setup.
    - Enables the "File System" audit subcategory via auditpol.
    - Applies a SACL to the target file so that any successful read attempt
      (cat, cp, smbclient get, etc.) is recorded as Security Event ID 4663.

.PARAMETER HoneypotFile
    Absolute path to the honeypot file (e.g. C:\Shares\api-keys\credentials.txt).

.EXAMPLE
    .\setup-sacl.ps1 -HoneypotFile "C:\Shares\api-keys\credentials.txt"
#>

param(
    [Parameter(Mandatory)]
    [string]$HoneypotFile
)

if (-not (Test-Path $HoneypotFile)) {
    Write-Error "File not found: $HoneypotFile"
    exit 1
}

# Enable Object Access / File System auditing (logs Event ID 4663 on file access)
Write-Host "[*] Enabling File System audit policy..."
auditpol /set /subcategory:"File System" /success:enable | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Error "auditpol failed. Make sure you are running as Administrator."
    exit 1
}

# Apply SACL: audit successful read operations by Everyone on the specific file
Write-Host "[*] Applying SACL to: $HoneypotFile"

$acl = Get-Acl -Path $HoneypotFile
$auditRule = New-Object System.Security.AccessControl.FileSystemAuditRule(
    "Everyone",
    "ReadData,ReadAttributes,ReadExtendedAttributes",
    "Success"
)
$acl.AddAuditRule($auditRule)
Set-Acl -Path $HoneypotFile -AclObject $acl

Write-Host "[+] SACL applied successfully."
Write-Host "[+] File token setup complete."
Write-Host "    Next: schedule monitor.ps1 as a task every 5 minutes."
