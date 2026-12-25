#!/usr/bin/env bash
# Перемикає код застосунку між вразливим і виправленим станом.
#   bash scripts/state.sh vuln    — оригінальний вразливий код (для знімків розділу 3)
#   bash scripts/state.sh fixed   — виправлений код
set -u
cd "$(dirname "$0")/.."
FILES="sqli_1.php phpi.php xss_get.php xss_stored_1.php commandi.php rlfi.php"
case "${1:-}" in
  vuln)
    cid=$(docker create raesene/bwapp) || { echo "Docker недоступний"; exit 1; }
    for f in $FILES; do docker cp "$cid:/app/$f" "app/$f" >/dev/null; done
    docker rm "$cid" >/dev/null
    echo "Код тепер ВРАЗЛИВИЙ — можна робити знімки для розділу 3 (атаки спрацьовують)." ;;
  fixed)
    for f in $FILES; do cp "fixes/app/$f" "app/$f"; done
    echo "Код тепер ВИПРАВЛЕНИЙ." ;;
  *) echo "Вжиток: bash scripts/state.sh vuln|fixed" ;;
esac
