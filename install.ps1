param(
    [ValidateSet("claude", "cursor", "antigravity", "codex", "gemini", "copilot", "project")]
    [string]$Target = "project",
    [ValidateSet("all", "core", "web", "ai", "mobile", "desktop")]
    [string]$Pack = "all",
    [string]$Dest = ""
)

$ErrorActionPreference = "Stop"

if (-not $Dest) {
    $Dest = switch ($Target) {
        "claude"      { Join-Path $HOME ".claude\skills" }
        "cursor"      { Join-Path $HOME ".cursor\skills" }
        "antigravity" { Join-Path $HOME ".gemini\antigravity\skills" }
        "codex"       { Join-Path $HOME ".codex\skills" }
        "gemini"      { Join-Path $HOME ".gemini\skills" }
        "copilot"     { Join-Path (Get-Location) ".github\skills" }
        "project"     { Join-Path (Get-Location) ".agents\skills" }
    }
}

$SkillsRoot = Join-Path $PSScriptRoot "skills"
$CoreSkills = @(
    "vibe-security-audit",
    "secrets-shield",
    "auth-idor-guard",
    "injection-xss-guard",
    "api-abuse-guard",
    "payment-webhook-guard",
    "upload-file-guard",
    "dep-supplychain-guard",
    "deploy-hardening-guard"
)

$Selected = switch ($Pack) {
    "all"     { (Get-ChildItem -Path $SkillsRoot -Directory | Sort-Object Name).Name }
    "core"    { $CoreSkills + @("prompt-ai-guard") }
    "web"     { $CoreSkills + @("frontend-boundary-guard", "oauth-otp-guard", "pii-data-guard", "graphql-trpc-guard", "realtime-cron-guard", "business-logic-guard", "webhook-outbound-guard", "comms-abuse-guard", "cache-cdn-guard", "db-migration-backup-guard", "pdf-export-guard", "regex-dos-guard", "audit-observability-guard", "serverless-edge-guard", "cicd-pipeline-guard") }
    "ai"      { $CoreSkills + @("prompt-ai-guard", "mcp-agent-guard", "realtime-cron-guard", "pii-data-guard", "deserialization-xml-guard", "serverless-edge-guard", "regex-dos-guard") }
    "mobile"  { $CoreSkills + @("mobile-app-guard", "oauth-otp-guard", "crypto-token-guard", "pii-data-guard", "graphql-trpc-guard") }
    "desktop" { $CoreSkills + @("browser-extension-guard", "crypto-token-guard", "deserialization-xml-guard", "pii-data-guard") }
}

New-Item -ItemType Directory -Force -Path $Dest | Out-Null

$count = 0
foreach ($skillName in $Selected) {
    $sourceSkill = Join-Path $SkillsRoot $skillName
    if (-not (Test-Path $sourceSkill)) { continue }
    $targetSkill = Join-Path $Dest $skillName
    if (Test-Path $targetSkill) {
        Remove-Item -Path $targetSkill -Recurse -Force
    }
    Copy-Item -Path $sourceSkill -Destination $targetSkill -Recurse -Force
    $count++
}

Write-Host "Installed $count Guard the Vibe skills (pack: $Pack) into: $Dest" -ForegroundColor Cyan
