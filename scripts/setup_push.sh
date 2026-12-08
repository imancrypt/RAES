#!/usr/bin/env bash
# GitHub girişi yapar ve git'in gh token'ini kullanmasını sağlar.
# Sonrasında cron'daki otomatik push çalışır.
set -euo pipefail

gh auth login
gh auth setup-git

cd /home/hacizadehfarid84/RAES
git push -u origin main
git push origin v6.0.0
echo "GitHub push hazır. Sonraki değişiklikler otomatik commit + push edilir."
