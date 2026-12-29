#!/usr/bin/env sh
set -eu

TARGET="project"
PACK="all"
DEST=""

while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      TARGET="${2:-project}"
      shift 2
      ;;
    --pack)
      PACK="${2:-all}"
      shift 2
      ;;
    --dest)
      DEST="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: ./install.sh [--target claude|cursor|antigravity|codex|gemini|copilot|project] [--pack all|core|web|ai|mobile|desktop] [--dest <dir>]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if [ -z "$DEST" ]; then
  case "$TARGET" in
    claude)      DEST="$HOME/.claude/skills" ;;
    cursor)      DEST="$HOME/.cursor/skills" ;;
    antigravity) DEST="$HOME/.gemini/antigravity/skills" ;;
    codex)       DEST="$HOME/.codex/skills" ;;
    gemini)      DEST="$HOME/.gemini/skills" ;;
    copilot)     DEST="./.github/skills" ;;
    project)     DEST="./.agents/skills" ;;
    *)
      echo "Unsupported target: $TARGET (use claude, cursor, antigravity, codex, gemini, copilot or project)" >&2
      exit 1
      ;;
  esac
fi

CORE_SKILLS="vibe-security-audit secrets-shield auth-idor-guard injection-xss-guard api-abuse-guard payment-webhook-guard upload-file-guard dep-supplychain-guard deploy-hardening-guard"

case "$PACK" in
  all)
    SELECTED=""
    for d in "$SCRIPT_DIR"/skills/*; do
      [ -d "$d" ] || continue
      SELECTED="$SELECTED $(basename "$d")"
    done
    ;;
  core)
    SELECTED="$CORE_SKILLS prompt-ai-guard"
    ;;
  web)
    SELECTED="$CORE_SKILLS frontend-boundary-guard oauth-otp-guard pii-data-guard graphql-trpc-guard realtime-cron-guard business-logic-guard webhook-outbound-guard comms-abuse-guard cache-cdn-guard db-migration-backup-guard pdf-export-guard regex-dos-guard audit-observability-guard serverless-edge-guard cicd-pipeline-guard"
    ;;
  ai)
    SELECTED="$CORE_SKILLS prompt-ai-guard mcp-agent-guard realtime-cron-guard pii-data-guard deserialization-xml-guard serverless-edge-guard regex-dos-guard"
    ;;
  mobile)
    SELECTED="$CORE_SKILLS mobile-app-guard oauth-otp-guard crypto-token-guard pii-data-guard graphql-trpc-guard"
    ;;
  desktop)
    SELECTED="$CORE_SKILLS browser-extension-guard crypto-token-guard deserialization-xml-guard pii-data-guard"
    ;;
  *)
    echo "Unsupported pack: $PACK (use all, core, web, ai, mobile or desktop)" >&2
    exit 1
    ;;
esac

mkdir -p "$DEST"
COUNT=0
for skill_name in $SELECTED; do
  skill_dir="$SCRIPT_DIR/skills/$skill_name"
  [ -d "$skill_dir" ] || continue
  rm -rf "$DEST/$skill_name"
  cp -R "$skill_dir" "$DEST/$skill_name"
  COUNT=$((COUNT + 1))
done

echo "Installed $COUNT Guard the Vibe skills (pack: $PACK) into: $DEST"
