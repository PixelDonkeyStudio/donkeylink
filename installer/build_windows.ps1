# Build the signed foolproof Windows installer. / 构建签名傻瓜安装包。
# Prereqs: Python 3.11+, pip install pyinstaller pystray Pillow, Inno Setup 6.
# Optional signing: set DONKEYLINK_CERT_THUMBPRINT (cert in store) or
# DONKEYLINK_PFX + DONKEYLINK_PFX_PASSWORD. Unsigned = prototype only.
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

python -m pip install --upgrade pyinstaller "pystray>=0.19" "Pillow>=10"
python -m PyInstaller --noconfirm --onefile --windowed --name DonkeyLink `
  --paths src --collect-submodules donkeylink src/donkeylink/app.py
New-Item -ItemType Directory -Force installer/dist | Out-Null
Copy-Item dist/DonkeyLink.exe installer/dist/DonkeyLink.exe -Force

function Sign-File($Path) {
  if ($env:DONKEYLINK_CERT_THUMBPRINT) {
    signtool sign /sha1 $env:DONKEYLINK_CERT_THUMBPRINT /fd SHA256 `
      /tr http://timestamp.digicert.com /td SHA256 $Path
  } elseif ($env:DONKEYLINK_PFX) {
    signtool sign /f $env:DONKEYLINK_PFX /p $env:DONKEYLINK_PFX_PASSWORD `
      /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 $Path
  } else {
    Write-Warning "UNSIGNED prototype build. Do not tell users to disable antivirus."
  }
}
Sign-File installer/dist/DonkeyLink.exe

$iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
if ($iscc) {
  & $iscc.Source installer/DonkeyLink.iss
  $setup = Get-ChildItem installer/dist/DonkeyLink-Setup-*.exe |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
  Sign-File $setup.FullName
  Get-FileHash $setup.FullName -Algorithm SHA256
} else {
  Write-Warning "Inno Setup (ISCC.exe) not found; exe built, installer skipped."
}
