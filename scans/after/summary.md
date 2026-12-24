# Зведення знахідок (after)

| Інструмент | Усього | Розподіл за рівнем |
|---|---|---|
| Semgrep | 114 | ERROR: 103, WARNING: 11 |
| gitleaks | 9 | SECRET: 9 |

## Знахідки у файлах підтверджених вразливостей

| V | Файл | Інструмент | Правило | Рядок |
|---|---|---|---|---|
| V2 | xss_get.php | Semgrep | echoed-request | 146 |
| V3 | xss_stored_1.php | Semgrep | tainted-sql-string | 81 |
