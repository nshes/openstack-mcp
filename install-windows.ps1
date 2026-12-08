# Run from native Windows PowerShell with native Windows Codex CLI installed.
[CmdletBinding()]
param(
    [string]$Distro = 'Ubuntu',
    [string]$InstallDirectory = $PSScriptRoot,
    [string]$Portal,
    [string]$PublicKey,
    [string]$SshIdentity
)
$ErrorActionPreference = 'Stop'
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    throw 'Install WSL2 Ubuntu 24.04+ first: wsl --install -d Ubuntu. Open Ubuntu once to create your Linux user, then rerun.'
}
if (-not (Get-Command codex -ErrorAction SilentlyContinue)) {
    throw 'Install the native Windows Codex CLI first, then rerun this installer in Windows PowerShell.'
}
$Source = (Resolve-Path -LiteralPath $InstallDirectory).Path
$LinuxSource = (& wsl.exe --distribution $Distro --exec wslpath -a -u $Source) -join "`n"
if ($LASTEXITCODE -ne 0 -or -not $LinuxSource.StartsWith('/') -or $LinuxSource.Contains("`n")) {
    throw "Could not translate the extracted install directory in WSL distro $Distro. Open that distro once and retry."
}
$Arguments = @('--distribution', $Distro, '--exec', 'bash', "$LinuxSource/install-desktop.sh")
if ($Portal) { $Arguments += @('--portal', $Portal) }
# Key paths refer to files inside the selected distro, e.g. /home/alex/.ssh/custom.pub.
if ($PublicKey) { $Arguments += @('--public-key', $PublicKey) }
if ($SshIdentity) { $Arguments += @('--ssh-identity', $SshIdentity) }
& wsl.exe @Arguments
if ($LASTEXITCODE -ne 0) { throw "Desktop setup failed in $Distro; follow its diagnostic and rerun." }
$LinuxHome = (& wsl.exe --distribution $Distro --exec printenv HOME) -join "`n"
if ($LASTEXITCODE -ne 0 -or -not $LinuxHome.StartsWith('/') -or $LinuxHome.Contains("`n") -or $LinuxHome.Contains("`r")) {
    throw "Could not determine the Linux home directory in $Distro."
}
$Launcher = "$LinuxHome/.local/share/portal-mcp/launch.sh"
# Keep -- literal when Codex resolves to a PowerShell shim.
$CodexArguments = @('mcp', 'add', 'openstack-portal', '--', 'wsl.exe', '--distribution', $Distro, '--exec', $Launcher)
& codex @CodexArguments
if ($LASTEXITCODE -ne 0) { throw 'Native Windows Codex MCP registration failed.' }
Write-Host "Registered openstack-portal in native Windows Codex using WSL distro $Distro."
