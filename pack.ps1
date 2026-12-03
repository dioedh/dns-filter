param([string]$Version = "v1.0.0")
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$out  = Join-Path $root ("dns-filter-$Version.zip")
if (Test-Path $out) { Remove-Item $out -Force }

# 只打包运行必需文件：tools / dist / 测试脚本一律不进包
$include = @('module.prop','customize.sh','action.sh','service.sh','boot.sh','zz-dnsfilter.sh','uninstall.sh',
             '使用说明.txt','install.bat','uninstall.bat',
             'bin','webroot','config.default')

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($out, 'Create')
try {
  foreach ($item in $include) {
    $src = Join-Path $root $item
    if (-not (Test-Path -LiteralPath $src)) { Write-Host "[!] 缺少 $item" -ForegroundColor Yellow; continue }
    $files = if ((Get-Item -LiteralPath $src).PSIsContainer) {
      Get-ChildItem -LiteralPath $src -Recurse -File
    } else { Get-Item -LiteralPath $src }
    foreach ($f in $files) {
      $rel = $f.FullName.Substring($root.Length + 1).Replace('\','/')
      $entry = $zip.CreateEntry($rel, [System.IO.Compression.CompressionLevel]::Optimal)
      $es = $entry.Open(); $fs = [System.IO.File]::OpenRead($f.FullName)
      $fs.CopyTo($es); $fs.Dispose(); $es.Dispose()
    }
  }
} finally { $zip.Dispose() }

$size = [math]::Round((Get-Item $out).Length / 1KB, 1)
Write-Host "[ok] $out  ($size KB)" -ForegroundColor Green

# 中文条目必须带 UTF-8 标志位（走原始字节，.NET 属性会剥掉 0x800 位）
$b = [System.IO.File]::ReadAllBytes($out)
$bad = @(); $checked = 0; $names = @()
for ($i = 0; $i -lt $b.Length - 46; $i++) {
  if ($b[$i] -eq 0x50 -and $b[$i+1] -eq 0x4b -and $b[$i+2] -eq 1 -and $b[$i+3] -eq 2) {
    $len = [int]$b[$i+28] -bor ([int]$b[$i+29] -shl 8)
    if ($len -le 0 -or ($i + 46 + $len) -gt $b.Length) { continue }
    $name = [System.Text.Encoding]::UTF8.GetString($b, $i + 46, $len)
    $names += $name
    if ($name -match '[^\x00-\x7F]') {
      $checked++
      $flag = [int]$b[$i+8] -bor ([int]$b[$i+9] -shl 8)
      if (($flag -band 0x800) -eq 0) { $bad += $name }
    }
  }
}
if ($bad.Count -gt 0) {
  Write-Host "[x] 中文条目缺 UTF-8 标志位：$($bad -join ', ')" -ForegroundColor Red
  exit 1
} else {
  Write-Host "[ok] 中文条目 UTF-8 标志位正常（共 $checked 个）" -ForegroundColor Green
}

$leak = $names | Where-Object { $_ -match '(^|/)(tools|dist)/|test|check|\.ps1$' }
if ($leak) { Write-Host "[!] 包内混入测试文件：$($leak -join ', ')" -ForegroundColor Red; exit 1 }
else { Write-Host "[ok] 包内无测试/脚本残留，共 $($names.Count) 个条目" -ForegroundColor Green }
