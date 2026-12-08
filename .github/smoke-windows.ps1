# Native PowerShell smoke only; these functions replace WSL and Codex completely.
$ErrorActionPreference = 'Stop'
$Source = Join-Path ([System.IO.Path]::GetTempPath()) ('portal source ' + [guid]::NewGuid())
$global:PortalSmokeCalls = [System.Collections.Generic.List[object]]::new()
$global:PortalSmokeFailSetup = $false
function global:wsl.exe {
    $global:PortalSmokeCalls.Add(@($args))
    $global:LASTEXITCODE = 0
    if ($args -contains 'wslpath') { '/mnt/c/fixture source' }
    elseif ($args -contains 'printenv') { '/home/fixture' }
    elseif ($args -contains 'bash') {
        if ($global:PortalSmokeFailSetup) { $global:LASTEXITCODE = 7 }
    }
    else { throw 'Unexpected fixture WSL request.' }
}
function global:codex {
    $global:PortalSmokeCalls.Add(@($args))
    $global:LASTEXITCODE = 0
}
try {
    New-Item -ItemType Directory -Path $Source | Out-Null
    $Installer = Join-Path $PSScriptRoot '../install-windows.ps1'
    & $Installer -Distro 'Fixture Distro' -InstallDirectory $Source -Portal 'https://portal.example' `
        -PublicKey '/home/fixture/portal key.pub' -SshIdentity '/home/fixture/guest key.pub'
    $ExpectedSetup = @('--distribution', 'Fixture Distro', '--exec', 'bash', '/mnt/c/fixture source/install-desktop.sh',
        '--portal', 'https://portal.example', '--public-key', '/home/fixture/portal key.pub',
        '--ssh-identity', '/home/fixture/guest key.pub')
    $ExpectedCodex = @('mcp', 'add', 'openstack-portal', '--', 'wsl.exe', '--distribution', 'Fixture Distro',
        '--exec', '/home/fixture/.local/share/portal-mcp/launch.sh')
    if (($global:PortalSmokeCalls[1] | ConvertTo-Json -Compress) -ne ($ExpectedSetup | ConvertTo-Json -Compress)) {
        throw 'WSL arguments lost a distro, option or path with spaces.'
    }
    if (($global:PortalSmokeCalls[3] | ConvertTo-Json -Compress) -ne ($ExpectedCodex | ConvertTo-Json -Compress)) {
        throw 'Native Codex arguments do not match the selected distro launcher.'
    }
    $global:PortalSmokeFailSetup = $true
    $global:PortalSmokeCalls.Clear()
    $Denied = $false
    try { & $Installer -Distro 'Fixture Distro' -InstallDirectory $Source }
    catch { $Denied = $_.Exception.Message -like 'Desktop setup failed*' }
    if (-not $Denied -or $global:PortalSmokeCalls.Count -ne 2) {
        throw 'A failed WSL setup must stop before Codex registration.'
    }
    Write-Host 'Native Windows PowerShell smoke passed; no real WSL, Codex, SSH or portal was used.'
}
finally {
    Remove-Item -LiteralPath $Source -Recurse -Force
    Remove-Item Function:/wsl.exe, Function:/codex
    Remove-Variable PortalSmokeCalls, PortalSmokeFailSetup -Scope Global
}
