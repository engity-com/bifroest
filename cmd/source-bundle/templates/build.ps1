#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$exitCode = 1
$environment = @{
    GOENV = 'off'
    GOWORK = 'off'
    GOTOOLCHAIN = 'local'
    CGO_ENABLED = '0'
    GOPROXY = 'off'
    GOSUMDB = 'off'
    GOFLAGS = '-mod=vendor -buildvcs=false'
}
foreach ($name in @('GOOS', 'GOARCH', 'GOARM', 'GOARM64', 'GOAMD64', 'GO386', 'GORISCV64', 'GOPPC64')) {
    $environment[$name] = $null
}
foreach ($name in @('GOOS', 'GOARCH', 'GOARM')) {
    $target = [Environment]::GetEnvironmentVariable("BIFROEST_TARGET_$name", 'Process')
    if ([string]::IsNullOrEmpty($target)) {
        $target = [Environment]::GetEnvironmentVariable($name, 'Process')
    }
    $environment["BIFROEST_TARGET_$name"] = $target
}
$previousEnvironment = @{}
Push-Location -LiteralPath $PSScriptRoot
try {
    if (!(Test-Path -LiteralPath 'source-bundle.json' -PathType Leaf) -or !(Test-Path -LiteralPath 'vendor' -PathType Container)) {
        throw 'Extract a complete offline source bundle before running build.ps1.'
    }
    $tools = @('go')
    if (-not (Test-Path -LiteralPath 'offline/webui-build.json' -PathType Leaf)) { $tools += 'bun' }
    foreach ($tool in $tools) {
        if (!(Get-Command $tool -CommandType Application -ErrorAction SilentlyContinue)) {
            throw "Missing required tool: $tool. See source-bundle.md; no tools are downloaded."
        }
    }
    foreach ($name in $environment.Keys) {
        $previousEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
        [Environment]::SetEnvironmentVariable($name, $environment[$name], 'Process')
    }
    & go run -mod=vendor -buildvcs=false ./cmd/build-single @args
    $exitCode = $LASTEXITCODE
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
}
finally {
    foreach ($name in $previousEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name], 'Process')
    }
    Pop-Location
}
exit $exitCode
