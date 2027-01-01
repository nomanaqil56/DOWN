$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Write-AllowAndExit {
    Write-Output '{}'
    exit 0
}

function Fail-Hook([string]$Message, [int]$ExitCode = 2) {
    [Console]::Error.WriteLine("check-git-push.ps1 ERROR: $Message")
    exit $ExitCode
}

try {
    $rawInput = [Console]::In.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($rawInput)) {
        Write-AllowAndExit
    }

    try {
        $payload = $rawInput | ConvertFrom-Json -ErrorAction Stop
    } catch {
        Fail-Hook "Invalid JSON hook payload: $($_.Exception.Message)" 2
    }

    if ($payload.terminationReason -ne 'NO_TOOL_CALL') {
        Write-AllowAndExit
    }
    if ($payload.PSObject.Properties['fullyIdle'] -and $payload.fullyIdle -eq $false) {
        Write-AllowAndExit
    }
    if ($payload.continuationActive -eq $true) {
        Write-AllowAndExit
    }

    $candidateDir = $null
    if ($payload.PSObject.Properties['cwd'] -and -not [string]::IsNullOrWhiteSpace($payload.cwd) -and (Test-Path -LiteralPath $payload.cwd)) {
        $candidateDir = $payload.cwd
    } else {
        $candidateDir = (Resolve-Path (Join-Path $PSScriptRoot '..\..') -ErrorAction Stop).Path
    }

    $repoRoot = (git -C $candidateDir rev-parse --show-toplevel 2>&1)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($repoRoot | Out-String))) {
        Fail-Hook "git rev-parse --show-toplevel failed in '$candidateDir': $($repoRoot | Out-String)" 2
    }
    $repoRoot = ($repoRoot | Out-String).Trim()

    $statusRaw = git -C $repoRoot status --porcelain 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail-Hook "git status --porcelain failed in '$repoRoot': $($statusRaw | Out-String)" 2
    }
    $dirtyLines = @(
        $statusRaw |
        Where-Object { $_ -and $_.ToString().Trim() -ne '' }
    )

    $issues = New-Object System.Collections.Generic.List[string]
    if ($dirtyLines.Count -gt 0) {
        $issues.Add("$($dirtyLines.Count) uncommitted change(s) in working tree")
    }

    $headOut = git -C $repoRoot rev-parse --verify HEAD 2>&1
    if ($LASTEXITCODE -eq 0) {
        $upstream = git -C $repoRoot rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>&1
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($upstream | Out-String))) {
            $issues.Add('current branch has commits with no upstream remote branch configured')
        } else {
            $upstreamName = ($upstream | Out-String).Trim()
            $aheadRaw = git -C $repoRoot rev-list --count '@{u}..HEAD' 2>&1
            if ($LASTEXITCODE -ne 0) {
                Fail-Hook "git rev-list --count failed for '$upstreamName..HEAD': $($aheadRaw | Out-String)" 2
            }
            if (-not [string]::IsNullOrWhiteSpace(($aheadRaw | Out-String))) {
                $aheadCount = [int](($aheadRaw | Out-String).Trim())
                if ($aheadCount -gt 0) {
                    $issues.Add("$aheadCount unpushed commit(s) ahead of $upstreamName")
                }
            }
        }
    }

    if ($issues.Count -gt 0) {
        $summary = ($issues -join '; ')
        $response = @{
            decision = 'continue'
            reason   = "Git safety check found $summary in $repoRoot. Inspect working tree, verify exact staged diff (excluding secrets, build artifacts, and any unrelated user modifications), commit ONLY authorized task changes, and push before finishing."
        } | ConvertTo-Json -Compress
        Write-Output $response
        exit 0
    }

    Write-AllowAndExit
} catch {
    Fail-Hook "Unexpected hook failure: $($_.Exception.Message)" 2
}
