param([Parameter(Mandatory=$true)][string]$Version)
$ErrorActionPreference = 'Continue'
$apks = @("C:\tmp\sigil-framework-$Version.apk", "C:\tmp\sigil-dummy-provider-$Version.apk", "C:\tmp\sigil-bitwarden-provider-$Version.apk")
foreach ($apk in $apks) {
  Write-Output "=== installing $apk"
  $job = Start-Job -ScriptBlock { param($a) & adb install $a 2>&1 } -ArgumentList $apk
  $deadline = (Get-Date).AddSeconds(90)
  while ($job.State -eq 'Running' -and (Get-Date) -lt $deadline) {
    & adb shell uiautomator dump /sdcard/window_dump.xml 2>$null | Out-Null
    & adb pull /sdcard/window_dump.xml C:\tmp\window_dump.xml 2>$null | Out-Null
    if (Test-Path C:\tmp\window_dump.xml) {
      $xml = Get-Content C:\tmp\window_dump.xml -Raw
      $matches = [regex]::Matches($xml, 'text="(?<t>[^"]*)"[^>]*bounds="\[(?<x1>\d+),(?<y1>\d+)\]\[(?<x2>\d+),(?<y2>\d+)\]"')
      foreach ($m in $matches) {
        $t = $m.Groups['t'].Value
        if ($t -match '^(Install|Accept|Continue|Allow|OK|Install anyway)$') {
          $cx = [int](([int]$m.Groups['x1'].Value + [int]$m.Groups['x2'].Value) / 2)
          $cy = [int](([int]$m.Groups['y1'].Value + [int]$m.Groups['y2'].Value) / 2)
          Write-Output "tapping '$t' at $cx,$cy"
          & adb shell input tap $cx $cy
          Start-Sleep -Milliseconds 800
        }
      }
    }
    Start-Sleep -Milliseconds 500
  }
  $out = Receive-Job $job -Wait -ErrorAction SilentlyContinue
  Write-Output $out
  Remove-Job $job -Force -ErrorAction SilentlyContinue
}
& adb shell dumpsys package io.github.fahadbinhussain.sigil | Select-String 'versionName|versionCode'
& adb shell dumpsys package io.github.fahadbinhussain.sigil.dummy | Select-String 'versionName|versionCode'
& adb shell dumpsys package io.github.fahadbinhussain.sigil.bitwarden | Select-String 'versionName|versionCode'
