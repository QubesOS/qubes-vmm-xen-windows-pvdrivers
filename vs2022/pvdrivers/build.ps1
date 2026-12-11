param(
    [string]$component_dir,
    [string]$cfg # driver configuration (free/checked)
)

echo "Building PV drivers ($cfg)..."

if (! (Test-Path -Path "env:QB_SCRIPTS")) {
  echo "[!] QB_SCRIPTS variable not set"
  exit 1
}

if (! (Test-Path -Path "env:EnterpriseWDK")) {
  . $env:QB_SCRIPTS\common.ps1
  $env:EWDK_PATH = Find-EWDK
  Launch-EWDK
}

foreach ($patch in (Get-ChildItem -Path "$component_dir\patches\*.patch" -ErrorAction SilentlyContinue | Sort-Object Name)) {
  & git -C "$component_dir" apply --reverse --check $patch.FullName 2>$null
  if ($LASTEXITCODE -ne 0) {
    echo "Applying $($patch.Name)"
    & git -C "$component_dir" apply --check $patch.FullName
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & git -C "$component_dir" apply $patch.FullName
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  }
}

foreach ($driver in @("xenbus", "xeniface", "xenvbd", "xenvif", "xennet")) {
  echo "Building $driver"
  cd "$component_dir\$driver"
  if (! (Test-Path "$driver\x64")) {
    New-Item -Path "$driver\x64" -ItemType Directory -Force | Out-Null
  }
  & .\build.ps1 $cfg x64 Off # no signing
}
