$adb = "C:\Users\Fahmirifa\AppData\Local\Android\Sdk\platform-tools\adb.exe"
$tests = @(
  @{ name = "Dashboard"; needle = "SKOR" },
  @{ name = "Security Analyzer"; needle = "REFRESH" },
  @{ name = "Intruder/Fuzzer"; needle = "MULAI FUZZ" },
  @{ name = "Traffic Monitor"; needle = "ANALISIS" },
  @{ name = "Port Database"; needle = "PROTOKOL" },
  @{ name = "HTTP Inspector"; needle = "PARSE REQUEST" },
  @{ name = "Reports"; needle = "EKSPOR" },
  @{ name = "Settings"; needle = "SIMPAN" },
  @{ name = "Crypto Lab"; needle = "HMAC" }
)

function Dump([string]$path) {
  & $adb -s emulator-5554 shell uiautomator dump /data/local/tmp/smoke.xml | Out-Null
  return (& $adb -s emulator-5554 shell cat /data/local/tmp/smoke.xml)
}

foreach ($t in $tests) {
  $name = $t.name
  $needle = $t.needle
  & $adb -s emulator-5554 shell input tap 74 137 | Out-Null
  Start-Sleep -Milliseconds 800
  $x = Dump
  $attr = "content-desc=" + [char]34 + $name + [char]34
  if ($x -notmatch [regex]::Escape($attr)) {
    & $adb -s emulator-5554 shell input swipe 500 1800 500 600 300 | Out-Null
    & $adb -s emulator-5554 shell input swipe 500 1800 500 600 300 | Out-Null
    Start-Sleep -Milliseconds 500
    $x = Dump
  }
  if ($x -notmatch [regex]::Escape($attr)) {
    & $adb -s emulator-5554 shell input swipe 500 600 500 1800 300 | Out-Null
    & $adb -s emulator-5554 shell input swipe 500 600 500 1800 300 | Out-Null
    Start-Sleep -Milliseconds 500
    $x = Dump
  }
  $pattern = [regex]::Escape($attr) + '[^>]*?bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"'
  $m = [regex]::Match($x, $pattern)
  if (-not $m.Success) { "MISSING_DRAWER $name"; continue }
  $cx = [int](([int]$m.Groups[1].Value + [int]$m.Groups[3].Value) / 2)
  $cy = [int](([int]$m.Groups[2].Value + [int]$m.Groups[4].Value) / 2)
  & $adb -s emulator-5554 shell input tap $cx $cy | Out-Null
  Start-Sleep -Seconds 2
  $y = Dump
  if ($y -match [regex]::Escape($needle)) { "OK $name" } else { "MISSING_CONTENT $name expected=$needle" }
}

$fatal = & $adb -s emulator-5554 logcat -d -t 800 *:E | Select-String "FATAL EXCEPTION|AndroidRuntime"
if ($fatal) { "FATAL_FOUND"; $fatal | Select-Object -Last 5 } else { "NO_FATAL" }
