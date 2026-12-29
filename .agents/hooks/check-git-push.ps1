$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

function Write-AllowAndExit {
    Write-Output '{}'
    exit 0
}

try {
    $rawInput = [Console]::In.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($rawInput)) {
        Write-AllowAndExit
    }

    $payload = $rawInput | ConvertFrom-Json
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
        $candidateDir = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
    }

    $repoRoot = (git -C $candidateDir rev-parse --show-toplevel 2>$null)
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($repoRoot)) {
        Write-AllowAndExit
    }
    $repoRoot = ($repoRoot | Out-String).Trim()

    $dirtyLines = @(
        git -C $repoRoot status --porcelain 2>$null |
        Where-Object { $_ -and $_.Trim() -ne '' }
    )

    $issues = New-Object System.Collections.Generic.List[string]
    if ($dirtyLines.Count -gt 0) {
        $issues.Add("$($dirtyLines.Count) uncommitted change(s) in working tree")
    }

    git -C $repoRoot rev-parse --verify HEAD 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        $upstream = git -C $repoRoot rev-parse --abbrev-ref --symbolic-full-name '@{u}' 2>$null
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($upstream | Out-String))) {
            $issues.Add('current branch has commits with no upstream remote branch configured')
        } else {
            $upstreamName = ($upstream | Out-String).Trim()
            $aheadRaw = git -C $repoRoot rev-list --count '@{u}..HEAD' 2>$null
            if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace(($aheadRaw | Out-String))) {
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
            reason   = "Git auto-push check found $summary in $repoRoot. Review changes, commit them, and push to origin before finishing."
        } | ConvertTo-Json -Compress
        Write-Output $response
        exit 0
    }

    Write-AllowAndExit
} catch {
    Write-AllowAndExit
}
