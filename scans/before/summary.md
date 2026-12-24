# Зведення знахідок (before)

| Інструмент | Усього | Розподіл за рівнем |
|---|---|---|
| Semgrep | 123 | ERROR: 111, WARNING: 12 |
| Trivy image | 1783 | HIGH: 28, LOW: 493, MEDIUM: 1262 |
| gitleaks | 9 | SECRET: 9 |

## Знахідки у файлах підтверджених вразливостей

| V | Файл | Інструмент | Правило | Рядок |
|---|---|---|---|---|
| V4 | commandi.php | Semgrep | echoed-request | 140 |
| V4 | commandi.php | Semgrep | tainted-exec | 140 |
| V4 | commandi.php | Semgrep | tainted-exec | 140 |
| V1 | sqli_1.php | Semgrep | tainted-sql-string | 143 |
| V1 | sqli_1.php | Semgrep | echoed-request | 181 |
| V1 | sqli_1.php | Semgrep | echoed-request | 182 |
| V1 | sqli_1.php | Semgrep | echoed-request | 183 |
| V1 | sqli_1.php | Semgrep | echoed-request | 184 |
| V1 | sqli_1.php | Semgrep | echoed-request | 185 |
| V2 | xss_get.php | Semgrep | echoed-request | 144 |
| V3 | xss_stored_1.php | Semgrep | tainted-sql-string | 81 |
