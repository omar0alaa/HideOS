# Sets up the Android build environment for this process only (nothing is
# written to the user's environment or the registry), then runs the given
# command. Used by `pnpm android ...`:
#
#   pnpm android:build                # signed release APK (arm64; --universal for all ABIs)
#   pnpm android:build --debug        # debug APK
#   pnpm android build ...            # the Tauri CLI directly (needs Windows Developer Mode)
#   pnpm android:check                # cargo check for aarch64-linux-android
#
# Override any location by setting the variable before running, e.g.
#   $env:ANDROID_HOME = 'D:\Android\Sdk'; pnpm android build --apk

$ErrorActionPreference = 'Stop'

function Set-Default([string]$name, [string]$value) {
    if (-not [Environment]::GetEnvironmentVariable($name, 'Process')) {
        [Environment]::SetEnvironmentVariable($name, $value, 'Process')
    }
}

Set-Default 'ANDROID_HOME' (Join-Path $env:LOCALAPPDATA 'Android\Sdk')
if (-not $env:NDK_HOME) {
    $ndkRoot = Join-Path $env:ANDROID_HOME 'ndk'
    $ndk = Get-ChildItem $ndkRoot -Directory -ErrorAction SilentlyContinue |
        Sort-Object { [version]($_.Name -replace '[^0-9.].*$', '') } -Descending |
        Select-Object -First 1
    if ($ndk) { $env:NDK_HOME = $ndk.FullName }
}
if (-not $env:JAVA_HOME) {
    $jdk = Get-ChildItem 'C:\Program Files\Microsoft' -Directory -Filter 'jdk-17*' -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending | Select-Object -First 1
    if ($jdk) { $env:JAVA_HOME = $jdk.FullName }
}
$env:ANDROID_SDK_ROOT = $env:ANDROID_HOME
$env:ANDROID_NDK_HOME = $env:NDK_HOME

foreach ($name in 'ANDROID_HOME', 'NDK_HOME', 'JAVA_HOME') {
    $dir = [Environment]::GetEnvironmentVariable($name, 'Process')
    if (-not $dir -or -not (Test-Path $dir)) {
        Write-Error "$name isn't set and wasn't found. Install it or set $name."
    }
}

$env:PATH = @(
    (Join-Path $env:JAVA_HOME 'bin'),
    (Join-Path $env:ANDROID_HOME 'platform-tools'),
    $env:PATH
) -join [IO.Path]::PathSeparator

# The release keystore lives outside the repo; Gradle reads its properties
# file from here unless HIDEOS_KEYSTORE_PROPERTIES is already set.
Set-Default 'HIDEOS_KEYSTORE_PROPERTIES' (Join-Path $env:USERPROFILE '.hideos\android\keystore.properties')

if ($args.Count -eq 0) {
    Write-Host "ANDROID_HOME=$env:ANDROID_HOME"
    Write-Host "NDK_HOME=$env:NDK_HOME"
    Write-Host "JAVA_HOME=$env:JAVA_HOME"
    exit 0
}

$command = $args[0]
$rest = @()
if ($args.Count -gt 1) { $rest = $args[1..($args.Count - 1)] }
& $command @rest
exit $LASTEXITCODE
