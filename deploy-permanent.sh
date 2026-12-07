#!/usr/bin/env bash
# Permanent Free Deployment Helper for SkillTrust v1.0
# Supports:
#   ./deploy-permanent.sh github <repo-name>      (GitHub Pages — 100% free permanent URL + daily auto-sync Action)
#   ./deploy-permanent.sh cloudflare <project>    (Cloudflare Pages — 100% free unlimited bandwidth)

set -euo pipefail
cd "$(dirname "$0")"

TARGET="${1:-}"
NAME="${2:-skilltrust}"

if [[ "$TARGET" == "github" ]]; then
  if ! gh auth status >/dev/null 2>&1; then
    echo "[ACTION REQUIRED] Please log in to GitHub first:"
    echo "  gh auth login"
    exit 1
  fi
  echo "[INFO] Creating/pushing GitHub repository '$NAME' and enabling GitHub Pages..."
  if ! git remote get-url origin >/dev/null 2>&1; then
    gh repo create "$NAME" --public --source=. --remote=origin --push
  else
    git push -u origin main
  fi
  OWNER="$(gh api user -q .login)"
  gh api --method POST "repos/${OWNER}/${NAME}/pages" -f build_type=workflow >/dev/null 2>&1 || true
  echo "[OK] Pushed! GitHub Actions is deploying your permanent free site to:"
  echo "     https://${OWNER}.github.io/${NAME}/"
elif [[ "$TARGET" == "cloudflare" ]]; then
  echo "[INFO] Deploying apps/web/dist to Cloudflare Pages project '$NAME'..."
  npx --yes wrangler pages deploy apps/web/dist --project-name="$NAME"
else
  echo "Usage:"
  echo "  ./deploy-permanent.sh github [repo-name]"
  echo "  ./deploy-permanent.sh cloudflare [project-name]"
  exit 1
fi
