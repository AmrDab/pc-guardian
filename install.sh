#!/usr/bin/env bash
# Install the pc-guardian skill for Claude Code (or any agent that reads a skills folder) on macOS / Linux.
#   ./install.sh                      -> ~/.claude/skills/pc-guardian
#   ./install.sh --target DIR         -> DIR/pc-guardian
#   ./install.sh --mcp                also register the MCP server with Claude Code (needs node + claude CLI)
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
target="$HOME/.claude/skills"
mcp=0
while [ $# -gt 0 ]; do
    case "$1" in
        --target) shift; target="${1:?--target needs a folder}" ;;
        --mcp) mcp=1 ;;
        -h|--help) sed -n '2,5p' "$0"; exit 0 ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
    shift
done
[ -f "$here/skills/pc-guardian/SKILL.md" ] || { echo "Run this from the repository root." >&2; exit 1; }
dest="$target/pc-guardian"
mkdir -p "$target"
rm -rf "$dest"
cp -R "$here/skills/pc-guardian" "$dest"
chmod +x "$dest"/pcg.sh "$dest"/scripts/*/*.sh
echo "Installed skill: $dest"
if [ "$mcp" -eq 1 ]; then
    command -v node >/dev/null || { echo "node (>= 18) is required for the MCP server." >&2; exit 1; }
    command -v claude >/dev/null || { echo "The claude CLI was not found; see mcp/README.md for other clients." >&2; exit 1; }
    claude mcp add pc-guardian --scope user -e "PCG_SKILL_DIR=$dest" -- node "$here/mcp/server.mjs"
    echo "Registered MCP server 'pc-guardian' with Claude Code."
else
    echo "MCP (optional): node \"$here/mcp/server.mjs\"   see mcp/README.md"
fi
