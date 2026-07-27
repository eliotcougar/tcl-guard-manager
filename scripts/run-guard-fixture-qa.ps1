param(
    [string]$AdbPath = "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe",
    [switch]$UseReverseTunnel,
    [switch]$Reboot,
    [int]$TimeoutSeconds = 30,
    [string[]]$ManagedPackages = @(
        "com.eliotcougar.tclcompanion",
        "com.v2ray.ang"
    ),
    [string]$ExpectedVpnPackage = "com.v2ray.ang"
)

$ErrorActionPreference = "Stop"
$GuardPackage = "com.tcl.guard"
$GuardService = "com.tcl.guard/.memorymanager.TGuardService"
$CompanionPackage = "com.eliotcougar.tclcompanion"
$BaselinePackages = @(
    "com.tcl.tvinput",
    "com.google.android.katniss",
    "com.tcl.guard"
)

function Invoke-Adb {
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments)

    $output = & $AdbPath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "adb $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
    return $output
}

function Get-GuardDump {
    return (Invoke-Adb shell dumpsys activity service $GuardService) -join "`n"
}

function Test-GuardContains {
    param(
        [string]$Dump,
        [string]$PackageName
    )

    $escaped = [regex]::Escape($PackageName)
    return $Dump -match "(?m)^[ \t]*KillWhiteList:[ \t]+$escaped[ \t]*`r?$"
}

if (-not (Test-Path -LiteralPath $AdbPath -PathType Leaf)) {
    throw "adb was not found at $AdbPath"
}

$devices = @(Invoke-Adb devices) |
    Select-Object -Skip 1 |
    Where-Object { $_ -match "\sdevice(?:\s|$)" }
if ($devices.Count -ne 1) {
    throw "Expected exactly one online adb device, found $($devices.Count)"
}

# This check is intentionally strict. The reset command below must never run
# against the genuine privileged TCL Security Guard package.
$guardPackageDump = (Invoke-Adb shell dumpsys package $GuardPackage) -join "`n"
if ($guardPackageDump -notmatch "versionName=fixture-0\.1") {
    throw "Refusing to run: com.tcl.guard is not the fixture-0.1 package"
}
$runAs = (Invoke-Adb shell run-as $GuardPackage id) -join "`n"
if ($runAs -notmatch "uid=") {
    throw "Refusing to run: com.tcl.guard is not debuggable"
}

if ($UseReverseTunnel -and -not $Reboot) {
    Invoke-Adb reverse tcp:5555 tcp:5555 | Out-Null
}

if ($Reboot) {
    Invoke-Adb reboot | Out-Null
    Invoke-Adb wait-for-device | Out-Null

    $bootDeadline = [DateTime]::UtcNow.AddSeconds(60)
    do {
        $bootCompleted = ((Invoke-Adb shell getprop sys.boot_completed) -join "").Trim()
        if ($bootCompleted -eq "1") {
            break
        }
        Start-Sleep -Seconds 1
    } while ([DateTime]::UtcNow -lt $bootDeadline)
    if ($bootCompleted -ne "1") {
        throw "Android did not finish booting within 60 seconds"
    }

    # BOOT_COMPLETED can be reported before queued application receivers have
    # finished. Wait for the companion's foreground monitor instead of racing
    # the receiver immediately after sys.boot_completed becomes 1.
    $serviceDeadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        $companionServices =
            (Invoke-Adb shell dumpsys activity services $CompanionPackage) -join "`n"
        if ($companionServices -match
            [regex]::Escape("$CompanionPackage/.ProtectionService")) {
            break
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $serviceDeadline)
    if ($companionServices -notmatch
        [regex]::Escape("$CompanionPackage/.ProtectionService")) {
        throw "TCL Guard Manager monitoring did not start within $TimeoutSeconds seconds after boot"
    }
    Write-Output "PASS: TCL Guard Manager foreground monitor started from its boot receiver"

    if ($UseReverseTunnel) {
        # Emulator reverse mappings terminate at the host adb port. Android TV
        # resets adbd to USB mode during reboot, so restore TCP mode only after
        # boot has completed, then recreate the test-only loopback bridge.
        Invoke-Adb tcpip 5555 | Out-Null
        Invoke-Adb wait-for-device | Out-Null
        Invoke-Adb reverse tcp:5555 tcp:5555 | Out-Null
    }
}

Invoke-Adb shell am start-foreground-service -n $GuardService | Out-Null

if (-not $Reboot) {
    $companionServices =
        (Invoke-Adb shell dumpsys activity services $CompanionPackage) -join "`n"
}
if ($companionServices -notmatch [regex]::Escape("$CompanionPackage/.ProtectionService")) {
    throw "TCL Guard Manager monitoring is not armed; authorize and apply in the app first"
}

$before = Get-GuardDump
foreach ($packageName in $BaselinePackages) {
    if (-not (Test-GuardContains $before $packageName)) {
        throw "Fixture baseline is missing before reset: $packageName"
    }
}

Invoke-Adb shell dumpsys activity service $GuardService reset | Out-Null
$afterReset = Get-GuardDump
foreach ($packageName in $BaselinePackages) {
    if (-not (Test-GuardContains $afterReset $packageName)) {
        throw "Fixture reset removed baseline package: $packageName"
    }
}
foreach ($packageName in $ManagedPackages) {
    if (Test-GuardContains $afterReset $packageName) {
        throw "Fixture reset did not remove managed package: $packageName"
    }
}

$timer = [System.Diagnostics.Stopwatch]::StartNew()
$restorationTimeoutSeconds = if ($Reboot) {
    [Math]::Max($TimeoutSeconds, 60)
} else {
    $TimeoutSeconds
}
$deadline = [DateTime]::UtcNow.AddSeconds($restorationTimeoutSeconds)
$restored = $false
do {
    $current = Get-GuardDump
    $restored = @($ManagedPackages | Where-Object {
        -not (Test-GuardContains $current $_)
    }).Count -eq 0
    if ($restored) {
        break
    }
    Start-Sleep -Milliseconds 500
} while ([DateTime]::UtcNow -lt $deadline)
$timer.Stop()

if (-not $restored) {
    throw "Managed packages were not restored within $restorationTimeoutSeconds seconds"
}
foreach ($packageName in $BaselinePackages) {
    if (-not (Test-GuardContains $current $packageName)) {
        throw "Whitelist restoration removed baseline package: $packageName"
    }
}

if ($ExpectedVpnPackage) {
    $actualVpn =
        ((Invoke-Adb shell settings get secure always_on_vpn_app) -join "").Trim()
    if ($actualVpn -ne $ExpectedVpnPackage) {
        throw "Expected always-on VPN $ExpectedVpnPackage, found $actualVpn"
    }
}

$elapsed = [math]::Round($timer.Elapsed.TotalSeconds, 2)
Write-Output "PASS: restored $($ManagedPackages -join ', ') in $elapsed seconds"
Write-Output "PASS: preserved $($BaselinePackages -join ', ')"
if ($ExpectedVpnPackage) {
    Write-Output "PASS: always-on VPN is $ExpectedVpnPackage"
}
