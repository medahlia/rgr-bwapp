#!/usr/bin/env bash
# Повний прогін РГР однією командою: ./scripts/run_all.sh
# Сканування до -> тести до -> виправлення -> тести після -> сканування після -> коміт.
set -u
cd "$(dirname "$0")/.."
chmod +x scripts/*.sh
mkdir -p scans/before scans/after report/img

git add . && git commit -q -m "Модель загроз, скрипти сканування, тести, виправлення" || true
python3 -m pip install -q -r tests/requirements.txt

./scripts/scan.sh before
python3 -m pytest tests -v 2>&1 | tee scans/before/pytest.txt

./scripts/apply_fixes.sh
sleep 3
python3 -m pytest tests -v 2>&1 | tee scans/after/pytest.txt

./scripts/scan.sh after
git add scans && git commit -q -m "Результати сканування й тестів до/після" || true
echo "ГОТОВО. Результати в папці scans/"
