#!/usr/bin/env bash
# Повний прогін РГР однією командою: bash scripts/run_all.sh
# Фаза BEFORE виконується на ОРИГІНАЛЬНОМУ вразливому коді (береться з образу bWAPP),
# фаза AFTER — на виправленому. Так заміри «до/після» чесні й не залежать від стану репозиторію.
set -u
cd "$(dirname "$0")/.."
chmod +x scripts/*.sh 2>/dev/null || true
mkdir -p scans/before scans/after report/img
FILES="sqli_1.php phpi.php xss_get.php xss_stored_1.php commandi.php rlfi.php"

restore_vulnerable() {
  echo ">> Відновлюю оригінальні вразливі файли з образу raesene/bwapp"
  cid=$(docker create raesene/bwapp) || { echo "Docker недоступний"; exit 1; }
  for f in $FILES; do docker cp "$cid:/app/$f" "app/$f" >/dev/null; done
  docker rm "$cid" >/dev/null
}
apply_fixes() {
  echo ">> Застосовую виправлення (fixes/app -> app)"
  for f in $FILES; do cp "fixes/app/$f" "app/$f"; done
}

python3 -m pip install -q -r tests/requirements.txt 2>/dev/null || true

echo "===================== ФАЗА BEFORE (вразливий код) ====================="
restore_vulnerable
sleep 2
./scripts/scan.sh before
echo ">> Регресійні тести на вразливому коді (частина має ПАДАТИ — це нормально)"
python3 -m pytest tests -v 2>&1 | tee scans/before/pytest.txt || true

echo "===================== ФАЗА AFTER (виправлений код) ====================="
apply_fixes
sleep 2
SKIP_TRIVY_IMAGE=1 ./scripts/scan.sh after
echo ">> Регресійні тести на виправленому коді (усі мають ПРОХОДИТИ)"
python3 -m pytest tests -v 2>&1 | tee scans/after/pytest.txt || true

# Зберегти історію виправлень окремими комітами
./scripts/apply_fixes.sh || true

echo
echo "================================ ГОТОВО ================================"
echo "Результати: scans/before, scans/after. Залишилось зробити 6 знімків екрана."
