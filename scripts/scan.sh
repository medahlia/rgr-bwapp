#!/usr/bin/env bash
# Автоматизований аналіз захищеності bWAPP (етап 2 РГР).
# Запуск із кореня репозиторію:  ./scripts/scan.sh before   або   ./scripts/scan.sh after
# Усі інструменти запускаються в Docker, окремо встановлювати їх не потрібно.
set -u
PHASE="${1:?Вкажіть фазу: before або after}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="scans/$PHASE"
cd "$ROOT"
mkdir -p "$OUT"

SEMGREP_IMG="semgrep/semgrep:1.86.0"
GITLEAKS_IMG="zricethezav/gitleaks:v8.18.4"
TRIVY_IMG="aquasec/trivy:0.56.2"

echo "=== [1/4] SAST: Semgrep (правила p/php, p/owasp-top-ten) ==="
docker run --rm -v "$ROOT:/src" -w /src "$SEMGREP_IMG" \
  semgrep scan --config p/php --config p/owasp-top-ten \
  --json-output "$OUT/semgrep.json" --text-output "$OUT/semgrep.txt" app

echo "=== [2/4] Сканування секретів: gitleaks ==="
docker run --rm -v "$ROOT:/repo" "$GITLEAKS_IMG" \
  detect --no-git --source /repo/app --report-format json \
  --report-path "/repo/$OUT/gitleaks.json" --exit-code 0

echo "=== [3/4] SCA файлів застосунку: Trivy fs ==="
docker run --rm -v "$ROOT:/src" -v trivy-cache:/root/.cache "$TRIVY_IMG" \
  fs --scanners vuln,secret,misconfig --format json \
  --output "/src/$OUT/trivy-fs.json" /src/app

if [ "$PHASE" = "before" ] && [ "${SKIP_TRIVY_IMAGE:-0}" != "1" ]; then
  echo "=== [4/4] SCA образу raesene/bwapp: Trivy image ==="
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
    -v "$ROOT:/src" -v trivy-cache:/root/.cache "$TRIVY_IMG" \
    image --scanners vuln --format json --output "/src/$OUT/trivy-image.json" raesene/bwapp
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
    -v trivy-cache:/root/.cache "$TRIVY_IMG" \
    image --scanners vuln --severity HIGH,CRITICAL --format table raesene/bwapp > "$OUT/trivy-image.txt"
else
  echo "=== [4/4] Trivy image пропущено: виправлення змінюють код, а не образ ==="
fi

echo "=== Зведення ==="
python3 scripts/summarize_scans.py "$PHASE"
