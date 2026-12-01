# Smoke-test the installer config helpers without publishing a binary or
# changing the user's environment. Runs under PowerShell on Windows or Linux.
$ErrorActionPreference = 'Stop'

$Installer = Join-Path $PSScriptRoot 'install-client.ps1'
$Tokens = $null
$Errors = $null
$Ast = [System.Management.Automation.Language.Parser]::ParseFile($Installer, [ref]$Tokens, [ref]$Errors)
if ($Errors.Count -ne 0) { throw ($Errors -join "`n") }

# Load only the production helpers; the installer body makes user-scope changes.
foreach ($Name in 'Fail', 'Validate-WishAddress', 'Write-NewClientConfig') {
    $Definition = $Ast.Find({
        param($Node)
        $Node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $Node.Name -eq $Name
    }, $false)
    if (-not $Definition) { throw "missing installer function $Name" }
    . ([scriptblock]::Create($Definition.Extent.Text))
}

$Root = Join-Path ([IO.Path]::GetTempPath()) ('warden-config-smoke-' + [Guid]::NewGuid().ToString('N'))
$Config = Join-Path (Join-Path $Root 'fresh [fixture]') 'client.json'
try {
    $Address = '[2001:db8::1]:2222'
    Validate-WishAddress $Address
    Write-NewClientConfig $Config $Address
    $Before = [IO.File]::ReadAllBytes($Config)
    if ($Before[0] -ne 123) { throw 'expected JSON without a UTF-8 BOM' }
    $Decoded = [Text.Encoding]::UTF8.GetString($Before) | ConvertFrom-Json
    $Names = @($Decoded.PSObject.Properties.Name)
    if ($Names.Count -ne 1 -or $Names[0] -cne 'wish_addr' -or $Decoded.wish_addr -cne $Address) {
        throw 'fresh config must contain only the requested wish_addr'
    }

    $Rejected = $false
    try {
        Write-NewClientConfig $Config 'different.invalid:2222'
    } catch [IO.IOException] {
        $Rejected = $true
    }
    $After = [IO.File]::ReadAllBytes($Config)
    if (-not $Rejected -or [Convert]::ToBase64String($After) -cne [Convert]::ToBase64String($Before)) {
        throw 'config publication did not preserve the existing file'
    }
    if ([IO.Directory]::GetFileSystemEntries([IO.Path]::GetDirectoryName($Config)).Length -ne 1) {
        throw 'config publication left behind staged files'
    }
    Write-Output 'PowerShell client config smoke passed'
} finally {
    if ([IO.Directory]::Exists($Root)) { [IO.Directory]::Delete($Root, $true) }
}
