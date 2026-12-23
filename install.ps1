param(
    [ValidateSet("claude", "cursor", "antigravity", "codex", "project")]
    [string]$Target = "project",
    [string]$Dest = ""
)

$ErrorActionPreference = "Stop"

if (-not $Dest) {
    $Dest = switch ($Target) {
        "claude"      { Join-Path $HOME ".claude\skills" }
        "cursor"      { Join-Path $HOME ".cursor\skills" }
        "antigravity" { Join-Path $HOME ".gemini\antigravity\skills" }
        "codex"       { Join-Path $HOME ".codex\skills" }
        "project"     { Join-Path (Get-Location) ".agents\skills" }
    }
}

New-Item -ItemType Directory -Force -Path $Dest | Out-Null
$SkillsRoot = Join-Path $PSScriptRoot "skills"

$count = 0
Get-ChildItem -Path $SkillsRoot -Directory | ForEach-Object {
    $targetSkill = Join-Path $Dest $_.Name
    if (Test-Path $targetSkill) {
        Remove-Item -Path $targetSkill -Recurse -Force
    }
    Copy-Item -Path $_.FullName -Destination $targetSkill -Recurse -Force
    $count++
}

Write-Host "Installed $count Guard the Vibe skills into: $Dest" -ForegroundColor Cyan
