# mask-image.ps1 — 증적 이미지의 지정한 영역을 회색 상자로 덮어 PNG로 저장한다 (원본은 그대로 둠)
# 사용(PowerShell, 저장소 루트):
#   .\scripts\r7\mask-image.ps1 -In evidence\raw\R6-02a_console-web-nacl-rule100.png -Out evidence\public\R6-02a.png -Rect "1096,128,160,18"
#   -Rect 는 "x,y,너비,높이" — 여러 개면 -Rect "a,b,c,d","e,f,g,h"
# png·jpg·webp 모두 읽는다(Windows 이미지 코덱 WIC). 결과는 항상 PNG
param(
  [Parameter(Mandatory)] [string] $In,
  [Parameter(Mandatory)] [string] $Out,
  [Parameter(Mandatory)] [string[]] $Rect,
  [string] $Label = "가림"
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationCore, WindowsBase

$src = [IO.File]::OpenRead((Resolve-Path $In))
try {
  $frame = [Windows.Media.Imaging.BitmapDecoder]::Create($src, 'PreservePixelFormat', 'OnLoad').Frames[0]
} finally { $src.Close() }
$w = $frame.PixelWidth; $h = $frame.PixelHeight

$visual = New-Object Windows.Media.DrawingVisual
$dc = $visual.RenderOpen()
$dc.DrawImage($frame, (New-Object Windows.Rect 0, 0, $w, $h))
$fill = New-Object Windows.Media.SolidColorBrush ([Windows.Media.Color]::FromRgb(0x6b, 0x6b, 0x6b))
$face = New-Object Windows.Media.Typeface "Malgun Gothic"
foreach ($r in $Rect) {
  $p = $r -split ',' | ForEach-Object { [double]$_ }
  if ($p.Count -ne 4) { throw "Rect 형식은 x,y,너비,높이: $r" }
  $dc.DrawRectangle($fill, $null, (New-Object Windows.Rect $p[0], $p[1], $p[2], $p[3]))
  $size = [Math]::Max(8, [Math]::Min(14, $p[3] * 0.7))
  $text = New-Object Windows.Media.FormattedText $Label, ([Globalization.CultureInfo]::CurrentCulture), 'LeftToRight', $face, $size, ([Windows.Media.Brushes]::White), 1.0
  if ($text.Width -lt $p[2]) { $dc.DrawText($text, (New-Object Windows.Point ($p[0] + 3), ($p[1] + ($p[3] - $text.Height) / 2))) }
}
$dc.Close()

$bmp = New-Object Windows.Media.Imaging.RenderTargetBitmap $w, $h, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
$bmp.Render($visual)
$enc = New-Object Windows.Media.Imaging.PngBitmapEncoder
$enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bmp))
$dir = Split-Path -Parent $Out
if ($dir -and -not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir | Out-Null }
$fs = [IO.File]::Create($Out)
try { $enc.Save($fs) } finally { $fs.Close() }
"저장: $Out (${w}x${h}, 상자 $($Rect.Count)개)"
