"""Зводить звіти Semgrep, gitleaks і Trivy в одну таблицю (scans/<фаза>/summary.md)
та готує заготовку тріажу (scans/<фаза>/triage.csv).

Запуск: python3 scripts/summarize_scans.py before
"""
import collections
import csv
import json
import os
import sys

PHASE = sys.argv[1] if len(sys.argv) > 1 else "before"
D = os.path.join("scans", PHASE)
CONFIRMED = {  # файли вразливостей, підтверджених вручну (розділ 3 звіту)
    "sqli_1.php": "V1", "xss_get.php": "V2", "xss_stored_1.php": "V3",
    "commandi.php": "V4", "phpi.php": "V5", "rlfi.php": "V6",
}


def load(name):
    p = os.path.join(D, name)
    if not os.path.exists(p) or os.path.getsize(p) == 0:
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)


rows = []
sem = load("semgrep.json")
if sem:
    for r in sem.get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        cwe = meta.get("cwe", "")
        cwe = cwe[0] if isinstance(cwe, list) and cwe else cwe
        rows.append(["Semgrep", r["check_id"].split(".")[-1], r["path"].replace("app/", "", 1),
                     r["start"]["line"], r.get("extra", {}).get("severity", ""), str(cwe)[:60]])
gl = load("gitleaks.json")
if gl:
    for r in gl:
        rows.append(["gitleaks", r.get("RuleID", ""), r.get("File", "").replace("/repo/app/", ""),
                     r.get("StartLine", ""), "SECRET", "CWE-798"])
for name in ("trivy-fs.json", "trivy-image.json"):
    tv = load(name)
    if not tv:
        continue
    tool = "Trivy fs" if "fs" in name else "Trivy image"
    for res in tv.get("Results", []) or []:
        for v in res.get("Vulnerabilities", []) or []:
            rows.append([tool, v.get("VulnerabilityID", ""), f'{v.get("PkgName","")} {v.get("InstalledVersion","")}',
                         "", v.get("Severity", ""), (v.get("CweIDs") or [""])[0]])
        for s in res.get("Secrets", []) or []:
            rows.append([tool, s.get("RuleID", ""), res.get("Target", ""), s.get("StartLine", ""),
                         s.get("Severity", ""), "CWE-798"])
        for m in res.get("Misconfigurations", []) or []:
            rows.append([tool, m.get("ID", ""), res.get("Target", ""), "", m.get("Severity", ""), ""])

by_tool = collections.Counter(r[0] for r in rows)
by_sev = collections.Counter((r[0], r[4]) for r in rows)
with open(os.path.join(D, "summary.md"), "w", encoding="utf-8") as f:
    f.write(f"# Зведення знахідок ({PHASE})\n\n| Інструмент | Усього | Розподіл за рівнем |\n|---|---|---|\n")
    for t, n in sorted(by_tool.items()):
        sev = ", ".join(f"{s or '—'}: {c}" for (tt, s), c in sorted(by_sev.items()) if tt == t)
        f.write(f"| {t} | {n} | {sev} |\n")
    f.write("\n## Знахідки у файлах підтверджених вразливостей\n\n| V | Файл | Інструмент | Правило | Рядок |\n|---|---|---|---|---|\n")
    for r in rows:
        base = os.path.basename(str(r[2]))
        if base in CONFIRMED:
            f.write(f"| {CONFIRMED[base]} | {base} | {r[0]} | {r[1]} | {r[3]} |\n")
with open(os.path.join(D, "triage.csv"), "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f)
    w.writerow(["№", "Інструмент", "Правило/ID", "Файл/пакет", "Рядок", "Рівень", "CWE", "Висновок (TP/FP)", "Обґрунтування"])
    for i, r in enumerate(rows, 1):
        base = os.path.basename(str(r[2]))
        verdict = f"TP ({CONFIRMED[base]}, підтверджено вручну)" if base in CONFIRMED and r[0] == "Semgrep" else ""
        w.writerow([i, *r, verdict, ""])
print(f"Знахідок усього: {len(rows)}")
for t, n in sorted(by_tool.items()):
    print(f"  {t}: {n}")
print(f"Зведення: {D}/summary.md, заготовка тріажу: {D}/triage.csv")
