param(
    [string] $SourceFile = '',
    [string] $TargetFile = '',
    [string] $ApiBase = $(if ($env:ACCOUNT_PIPELINE_API) { $env:ACCOUNT_PIPELINE_API } else { 'http://127.0.0.1:9876' }),
    [int] $Concurrency = 1,
    [int] $OtpTimeout = 180,
    [double] $PollInterval = 3,
    [double] $RequestTimeout = 45,
    [ValidateSet('none', 'json', 'csv', 'txt')]
    [string] $CredentialExportFormat = 'none',
    [ValidateSet('', 'access_token', 'new_account_credentials')]
    [string] $CredentialExportMode = '',
    [switch] $AccessTokenExport,
    [switch] $Json,
    [switch] $SkipDependencyInstall
)

$ErrorActionPreference = 'Stop'
$appRoot = (Resolve-Path -LiteralPath $PSScriptRoot).Path
$client = Join-Path $appRoot 'change_email_cli.py'
$server = Join-Path $appRoot 'server.py'
$requirements = Join-Path $appRoot 'requirements.txt'
$venvPython = Join-Path $appRoot '.venv\Scripts\python.exe'
$pythonExe = ''
$pythonPrefix = @()
$pythonCandidates = @()
if (Test-Path -LiteralPath $venvPython -PathType Leaf) {
    $pythonCandidates += [pscustomobject]@{ Exe = $venvPython; Prefix = @() }
}
$pythonCommand = Get-Command python -ErrorAction SilentlyContinue
if ($pythonCommand) {
    $pythonCandidates += [pscustomobject]@{ Exe = $pythonCommand.Source; Prefix = @() }
}
$pyCommand = Get-Command py -ErrorAction SilentlyContinue
if ($pyCommand) {
    $pythonCandidates += [pscustomobject]@{ Exe = $pyCommand.Source; Prefix = @('-3') }
}
foreach ($candidate in $pythonCandidates) {
    $probeArgs = @($candidate.Prefix) + @(
        '-c',
        'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'
    )
    & $candidate.Exe @probeArgs 2>$null
    if ($LASTEXITCODE -eq 0) {
        $pythonExe = $candidate.Exe
        $pythonPrefix = @($candidate.Prefix)
        break
    }
}
if (-not $pythonExe) { throw '找不到 Python 3.10 或更高版本运行时' }

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    throw '找不到 Node.js；协议登录的 Sentinel 运行时需要 Node.js'
}

$dependencyProbe = @($pythonPrefix) + @('-c', 'import fastapi, uvicorn, requests, curl_cffi')
& $pythonExe @dependencyProbe 2>$null
if ($LASTEXITCODE -ne 0) {
    if ($SkipDependencyInstall) {
        throw 'Python 依赖未安装；请运行 python -m pip install -r requirements.txt'
    }
    if (-not (Test-Path -LiteralPath $requirements -PathType Leaf)) {
        throw "依赖清单不存在: $requirements"
    }
    Write-Output '正在安装独立运行所需的 Python 依赖...'
    $pipArgs = @($pythonPrefix) + @('-m', 'pip', 'install', '-r', $requirements)
    & $pythonExe @pipArgs
    if ($LASTEXITCODE -ne 0) { throw 'Python 依赖安装失败' }
}

function Wait-Endpoint([string] $Url, [string] $Label) {
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        if (Test-StandaloneEndpoint $Url) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "$Label 启动超时: $Url"
}

function Test-LocalHost([Uri] $Uri) {
    return $Uri.Scheme -eq 'http' -and $Uri.Host -in @('127.0.0.1', 'localhost')
}

function Test-StandaloneEndpoint([string] $Url) {
    try {
        $response = Invoke-RestMethod -Uri $Url -TimeoutSec 3
        return (
            $response.ok -eq $true -and
            $response.service -eq 'standalone-email-change' -and
            $response.runtime -eq 'embedded'
        )
    } catch {
        return $false
    }
}

function Test-TcpPort([string] $HostName, [int] $Port) {
    $clientSocket = [System.Net.Sockets.TcpClient]::new()
    try {
        $pending = $clientSocket.ConnectAsync($HostName, $Port)
        return $pending.Wait(300) -and $clientSocket.Connected
    } catch {
        return $false
    } finally {
        $clientSocket.Dispose()
    }
}

$healthUrl = $ApiBase.TrimEnd('/') + '/api/standalone-health'
if (-not (Test-StandaloneEndpoint $healthUrl)) {
    $apiUri = [Uri]$ApiBase
    if (-not (Test-LocalHost $apiUri)) {
        throw "独立服务未在线: $ApiBase"
    }
    if (Test-TcpPort $apiUri.Host $apiUri.Port) {
        throw "换绑端口已被其他服务占用: $ApiBase"
    }
    if (-not (Test-Path -LiteralPath $server -PathType Leaf)) {
        throw "换绑服务脚本不存在: $server"
    }
    $apiPort = if ($apiUri.Port -gt 0) { [string]$apiUri.Port } else { '9876' }
    $quotedServer = '"' + $server + '"'
    $serverArguments = @($pythonPrefix) + @($quotedServer, '--host', '127.0.0.1', '--port', $apiPort)
    Start-Process -FilePath $pythonExe `
        -ArgumentList $serverArguments `
        -WorkingDirectory $appRoot -WindowStyle Hidden | Out-Null
    Wait-Endpoint $healthUrl '独立邮箱换绑服务'
}

if (-not $SourceFile -and -not $TargetFile) {
    Write-Output ("邮箱换绑界面已启动: " + $ApiBase.TrimEnd('/') + '/')
    exit 0
}
if (-not $SourceFile -or -not $TargetFile) {
    throw '命令行执行需要同时提供 SourceFile 和 TargetFile'
}

$arguments = @(
    $client,
    '--source-file', $SourceFile,
    '--target-file', $TargetFile,
    '--api-base', $ApiBase,
    '--concurrency', $Concurrency,
    '--otp-timeout', $OtpTimeout,
    '--poll-interval', $PollInterval,
    '--request-timeout', $RequestTimeout
)
if ($Json) { $arguments += '--json' }
if ($AccessTokenExport) { $arguments += '--access-token-export' }
if ($CredentialExportMode) {
    $arguments += @('--credential-export-mode', $CredentialExportMode)
}
if ($CredentialExportFormat -ne 'none') {
    $arguments += @('--credential-export-format', $CredentialExportFormat)
}
$clientArguments = @($pythonPrefix) + $arguments
& $pythonExe @clientArguments
exit $LASTEXITCODE
