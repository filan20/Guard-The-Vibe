#!/usr/bin/env sh
set -eu

TARGET="project"
DEST=""

while [ $# -gt 0 ]; do
  case "$1" in
    --target)
      TARGET="${2:-project}"
      shift 2
      ;;
    --dest)
      DEST="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: ./install.sh [--target claude|cursor|antigravity|codex|project] [--dest <dir>]"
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
    project)     DEST="./.agents/skills" ;;
    *)
      echo "Unsupported target: $TARGET (use claude, cursor, antigravity, codex or project)" >&2
      exit 1
      ;;
  esac
fi

mkdir -p "$DEST"
for skill_dir in "$SCRIPT_DIR"/skills/*; do
  [ -d "$skill_dir" ] || continue
  skill_name="$(basename "$skill_dir")"
  rm -rf "$DEST/$skill_name"
  cp -R "$skill_dir" "$DEST/$skill_name"
done

echo "Installed 10 Guard the Vibe skills into: $DEST"
