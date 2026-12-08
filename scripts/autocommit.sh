#!/usr/bin/env bash
# Her dakika calisir: degisiklik varsa commit eder, origin'e push eder.
set -euo pipefail
REPO="/home/hacizadehfarid84/RAES"
LOG="/tmp/raes-autocommit.log"
cd "$REPO"

# Birlesim/rebase sirasinda karismaz
if [ -e .git/MERGE_HEAD ] || [ -e .git/REBASE_HEAD ] || [ -e .git/CHERRY_PICK_HEAD ]; then
    exit 0
fi

changed() { [ -n "$(git status --porcelain --untracked-files=normal)" ]; }
changed || exit 0
sleep 3                      # yarim yazilmis dosya riskine karsi kisa bekleme
changed || exit 0

git add -A
if git diff --cached --quiet; then
    exit 0
fi
git commit -m "auto: $(date '+%Y-%m-%d %H:%M:%S')" >>"$LOG" 2>&1 || exit 0

if git remote get-url origin >/dev/null 2>&1; then
    if ! git push origin HEAD >>"$LOG" 2>&1; then
        echo "$(date -Is) push basarisiz: gh auth login gerekebilir" >>"$LOG"
    fi
fi
