$adb = "C:\Users\Fahmirifa\AppData\Local\Android\Sdk\platform-tools\adb.exe"
$apk = "C:\Users\Fahmirifa\Downloads\CyberHunt\releases\CyberHunt_Flutter_v2.4.apk"
$serial = (& $adb devices | Select-String '^\S+\s+device$').Line.Split("`t")[0]
if (-not $serial) { throw "Tidak ada device ADB terhubung." }

& $adb -s $serial install -r $apk | Select-Object -Last 2
& $adb -s $serial shell input keyevent 224
& $adb -s $serial shell am force-stop com.portguard.portguard_mobile
& $adb -s $serial shell am start -n com.portguard.portguard_mobile/.MainActivity | Out-Null
Start-Sleep -Seconds 5

function Dump {
  & $adb -s $serial shell uiautomator dump /data/local/tmp/verify.xml | Out-Null
  return (& $adb -s $serial shell cat /data/local/tmp/verify.xml)
}

$x = Dump
foreach ($n in @("Konfirmasi Izin Audit", "Saya memiliki izin", "Lanjut")) {
  if ($x -match [regex]::Escape($n)) { "GATE_OK $n" } else { "GATE_MISSING $n" }
}

$m = [regex]::Match($x, 'class="android.widget.CheckBox"[^>]*?bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"')
if ($m.Success) {
  $cx = [int](([int]$m.Groups[1].Value + [int]$m.Groups[3].Value) / 2)
  $cy = [int](([int]$m.Groups[2].Value + [int]$m.Groups[4].Value) / 2)
  & $adb -s emulator-5554 shell input tap $cx $cy | Out-Null
  Start-Sleep -Milliseconds 300
  $x = Dump
}

$m = [regex]::Match($x, 'text="Lanjut"[^>]*?bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"')
if ($m.Success) {
  $cx = [int](([int]$m.Groups[1].Value + [int]$m.Groups[3].Value) / 2)
  $cy = [int](([int]$m.Groups[2].Value + [int]$m.Groups[4].Value) / 2)
  & $adb -s emulator-5554 shell input tap $cx $cy | Out-Null
  Start-Sleep -Seconds 1
}

& $adb -s $serial shell input tap 74 137 | Out-Null
Start-Sleep -Seconds 1
$y = Dump
foreach ($n in @("CYBERHUNT", "Network Security Toolkit", "Crypto Lab", "Scanner", "PERLU IZIN", "IZIN AKTIF")) {
  if ($y -match [regex]::Escape($n)) { "UI_OK $n" } else { "UI_MISSING $n" }
}

& $adb -s $serial shell screencap -p /data/local/tmp/cyberhunt_final.png
& $adb -s $serial pull /data/local/tmp/cyberhunt_final.png "C:\Users\Fahmirifa\Downloads\CyberHunt\outputs\screenshots\cyberhunt_final.png"
