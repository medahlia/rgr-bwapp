#!/usr/bin/env bash
# Застосовує виправлення по одному, кожне — окремим комітом (для історії «до/після»).
# Запуск із кореня репозиторію: ./scripts/apply_fixes.sh
set -e
cd "$(dirname "$0")/.."
fix() {  # $1 — файл, $2 — повідомлення коміту
  cp "fixes/app/$1" "app/$1"
  git add "app/$1"
  git commit -m "$2"
}
fix sqli_1.php       "V1: SQL-ін'єкція (CWE-89) — параметризований запит у sqli_1.php"
fix xss_get.php      "V2: відбитий XSS (CWE-79) — кодування виводу в xss_get.php"
fix xss_stored_1.php "V3: збережений XSS (CWE-79) — кодування виводу в xss_stored_1.php"
fix commandi.php     "V4: ін'єкція команд ОС (CWE-78) — білий список і escapeshellarg у commandi.php"
fix phpi.php         "V5: ін'єкція PHP-коду (CWE-95) — прибрано eval() у phpi.php"
fix rlfi.php         "V6: включення файлів (CWE-98) — білий список мов у rlfi.php"
git log --oneline -7
