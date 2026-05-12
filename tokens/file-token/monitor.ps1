#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Checks Windows Security logs for file read access and fires a canary token URL.

.DESCRIPTION
    Designed to run as a scheduled task every 5 minutes.
    - Reads the timestamp of the last execution from $MarkerFile.
    - Queries Event ID 4663 (An attempt was made to access an object) since that time.
    - Filters events to the specific honeypot file path.
    - If any access is found, calls the Thinkst Canarytokens URL to send an alert.
    - Updates $MarkerFile with the current timestamp for the next run.

.PARAMETER CanaryUrl
    The HTTP canary token URL generated at https://canarytokens.org (Web bug / URL type).

.PARAMETER HoneypotFile
    Absolute path to the honeypot file as it appears in Event ID 4663 Property[6],
    e.g. C:\Shares\api-keys\credentials.txt

.PARAMETER MarkerFile
    Path to a text file that persists the last-run timestamp between executions.
    Created automatically on first run.

.EXAMPLE
    .\monitor.ps1 `
        -CanaryUrl   "http://canarytokens.com/traffic/abc123/..." `
        -HoneypotFile "C:\Shares\api-keys\credentials.txt" `
        -MarkerFile  "C:\Scripts\file-token-last-run.txt"
#>

param(
    [Parameter(Mandatory)]
    [string]$CanaryUrl,

    [Parameter(Mandatory)]
    [string]$HoneypotFile,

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

# Query Security log for file access events since last run
try {
    $events = Get-WinEvent -FilterHashtable @{
        LogName   = 'Security'
        Id        = 4663          # An attempt was made to access an object
        StartTime = $lastRun
    } -ErrorAction Stop | Where-Object {
        $_.Properties[6].Value -eq $HoneypotFile
    }
} catch {
    $events = @()
}

# Fire the canary token if any matching events were found
if ($events.Count -gt 0) {
    Write-Host "[!] $($events.Count) file access event(s) detected. Triggering canary token..."
    Invoke-WebRequest -Uri $CanaryUrl -UseBasicParsing -TimeoutSec 10 -ErrorAction SilentlyContinue | Out-Null
} else {
    Write-Host "[-] No honeypot file access detected since $lastRun."
}

# Persist current timestamp for the next run
Get-Date | Out-File -FilePath $MarkerFile -Force
