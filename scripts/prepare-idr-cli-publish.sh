#!/usr/bin/env bash
# 将 Git 索引整理为「仅 idr-cli 公开发布」白名单（本地文件不删）。
#
# Usage:
#   ./scripts/prepare-idr-cli-publish.sh              # 刷新 index（保留现有 commit 历史）
#   ./scripts/prepare-idr-cli-publish.sh --orphan     # 新建无历史分支 idr-cli-public
#
# 完成后请检查 git status，确认无 jinshi / remote-windows / legacy GUI 等路径，
# 再 commit 并 push。若远程仓库已有 legacy 历史，建议 push 到新 repo 或 --orphan 分支。

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ORPHAN=0
BRANCH="idr-cli-public"
for arg in "$@"; do
  case "$arg" in
    --orphan) ORPHAN=1 ;;
    --branch=*) BRANCH="${arg#*=}" ;;
  esac
done

echo "== prepare idr-cli publish =="
echo "ROOT:   $ROOT"
echo "ORPHAN: $ORPHAN (branch=$BRANCH)"

if [[ $ORPHAN -eq 1 ]]; then
  git checkout --orphan "$BRANCH"
fi

# 清空 index，按 .gitignore 白名单重新加入
git rm -r --cached . >/dev/null 2>&1 || true

git add \
  .gitignore \
  LICENSE \
  README.md \
  syskb*.bin \
  modern/CMakeLists.txt \
  modern/README.md \
  modern/cmake \
  modern/include \
  modern/src \
  modern/tests \
  docs/CLI_COMMANDS.md \
  docs/BENCHMARK.md \
  docs/DISASM_REPLACEMENT.md \
  docs/DIS_DLL.md \
  docs/LINUX_PORT.md \
  docs/WINDOWS_DEPLOY.md \
  scripts/ci-modern.sh \
  scripts/ci-modern.ps1 \
  scripts/package-idr-cli.sh \
  scripts/package-idr-cli.ps1 \
  scripts/build-idr-cli-windows.ps1 \
  scripts/idr-cli.ps1 \
  scripts/deploy-idr-cli-local.ps1 \
  scripts/prepare-idr-cli-publish.sh \
  .github/workflows/modern-ci.yml \
  bin/.gitignore
git add -f bin/Idr.exe

echo ""
echo "== staged files ($(git diff --cached --name-only | wc -l | tr -d ' ') paths) =="
git diff --cached --name-only | head -40
TOTAL=$(git diff --cached --name-only | wc -l | tr -d ' ')
if [[ "$TOTAL" -gt 40 ]]; then
  echo "... and $((TOTAL - 40)) more"
fi

echo ""
echo "== check: sensitive paths should NOT appear below =="
SENSITIVE=$(git diff --cached --name-only --diff-filter=AM | grep -E \
  'jinshi|remote-windows|MIGRATION_PLAN|GUI_MODERN|VCL_DEPENDENCY|Idr\.bpr|Main\.(cpp|dfm)|\.cursor/' \
  || true)
if [[ -n "$SENSITIVE" ]]; then
  echo "ERROR: sensitive paths still staged:" >&2
  echo "$SENSITIVE" >&2
  exit 1
fi
echo "(none — OK)"

echo ""
echo "Next:"
echo "  git status"
echo "  git commit -m \"Publish idr-cli only\""
if [[ $ORPHAN -eq 1 ]]; then
  echo "  git push -u origin $BRANCH    # 或 push 到新 GitHub 空仓库"
else
  echo "  git push    # 若远程含 legacy 历史，建议改用 --orphan 或新 repo"
fi
