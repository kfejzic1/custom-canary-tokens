#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Checks Windows Security logs for SMB share access and fires a canary token URL.

.DESCRIPTION
    Designed to run as a scheduled task every 5 minutes.
    - Reads the timestamp of the last execution from $MarkerFile.
    - Queries Event ID 5140 (Network Share Object Was Accessed) since that time.
    - Filters events to the specific honeypot share path.
    - If any access is found, calls the Thinkst Canarytokens URL to send an alert.
    - Updates $MarkerFile with the current timestamp for the next run.

.PARAMETER CanaryUrl
    The HTTP canary token URL generated at https://canarytokens.org (Web bug / URL type).

.PARAMETER HoneypotFolder
    Absolute path to the honeypot folder as it appears in Event ID 5140 Property[8],
    e.g. \??\C:\Shares\api-keys

.PARAMETER MarkerFile
    Path to a text file that persists the last-run timestamp between executions.
    Created automatically on first run.

.EXAMPLE
    .\monitor.ps1 `
        -CanaryUrl    "http://canarytokens.com/traffic/abc123/..." `
        -HoneypotFolder "\??\C:\Shares\api-keys" `
        -MarkerFile   "C:\Scripts\dir-token-last-run.txt"
#>

param(
    [Parameter(Mandatory)]
    [string]$CanaryUrl,

    [Parameter(Mandatory)]
    [string]$HoneypotFolder,

    [Parameter(Mandatory)]
    [string]$MarkerFile
)

# Resolve last-run time (default to 5 minutes ago on first run)
if (Test-Path $MarkerFile) {
    $raw     = Get-Content $MarkerFile | Where-Object { $_.Trim() -ne '' } | Select-Object -First 1
    $lastRun = [datetime]::Parse($raw)
} else {
    $lastRun = (Get-Date).AddMinutes(-5)
}

# Query Security log for share access events since last run
$filter = @{
    LogName   = 'Security'
    Id        = 5140          # A network share object was accessed
    StartTime = $lastRun
}

try {
    $events = Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | Where-Object {
        $_.Properties[8].Value -eq $HoneypotFolder
    }
} catch {
    $events = @()
}

# Fire the canary token if any matching events were found
if ($events.Count -gt 0) {
    Write-Host "[!] $($events.Count) share access event(s) detected. Triggering canary token..."
    Invoke-WebRequest -Uri $CanaryUrl -UseBasicParsing -TimeoutSec 10 -ErrorAction SilentlyContinue | Out-Null
} else {
    Write-Host "[-] No honeypot share access detected since $lastRun."
}

# Persist current timestamp for the next run
Get-Date | Out-File -FilePath $MarkerFile -Force
