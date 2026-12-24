"""Регресійні тести для шести підтверджених вразливостей bWAPP.

Кожен тест надсилає те саме навантаження, яким вразливість підтверджено
вручну (розділ 3 звіту), і перевіряє, що атака більше не спрацьовує.
До виправлень тести на рівні low ПАДАЮТЬ, після виправлень — проходять
на всіх рівнях (low, medium, high).
"""
import uuid

SHA1_BUG = "6885858486f31043e5839c735d99457f045affd0"  # SHA-1 пароля "bug" з таблиці users


# V1. SQL-ін'єкція (CWE-89) — sqli_1.php ------------------------------------
def test_v1_sqli_union_does_not_leak_password_hashes(session, base_url):
    payload = "zzz' UNION SELECT 1,login,password,4,email,6,7 FROM users-- -"
    r = session.get(f"{base_url}/sqli_1.php", params={"title": payload, "action": "search"}, timeout=15)
    assert SHA1_BUG not in r.text, "UNION-ін'єкція повернула хеші паролів із таблиці users"
    assert "Error:" not in r.text, "Сторінка розкриває текст помилки СУБД (CWE-209)"


def test_v1_sqli_normal_search_still_works(session, base_url):
    r = session.get(f"{base_url}/sqli_1.php", params={"title": "Iron", "action": "search"}, timeout=15)
    assert "Iron Man" in r.text, "Звичайний пошук фільму перестав працювати"


# V2. Відбитий XSS (CWE-79) — xss_get.php -----------------------------------
def test_v2_reflected_xss_is_encoded(session, base_url):
    payload = '<script>alert("XSS_R")</script>'
    r = session.get(
        f"{base_url}/xss_get.php",
        params={"firstname": payload, "lastname": "Test", "form": "submit"},
        timeout=15,
    )
    assert payload not in r.text, "Сценарій повернувся в сторінку без кодування"
    assert "&lt;script&gt;" in r.text, "Очікувалося HTML-кодування введених даних"


# V3. Збережений XSS (CWE-79) — xss_stored_1.php ----------------------------
def test_v3_stored_xss_is_encoded(session, base_url):
    marker = "XSS_S_" + uuid.uuid4().hex[:8]
    payload = f'<script>alert("{marker}")</script>'
    url = f"{base_url}/xss_stored_1.php"
    try:
        session.post(url, data={"entry": payload, "blog": "submit", "entry_add": ""}, timeout=15)
        r = session.get(url, timeout=15)
        assert marker in r.text, "Запис не з'явився в блозі — перевірте стенд"
        assert payload not in r.text, "Збережений сценарій виводиться без кодування"
    finally:
        session.post(url, data={"blog": "submit", "entry_delete": ""}, timeout=15)


# V4. Ін'єкція команд ОС (CWE-78) — commandi.php ----------------------------
def test_v4_os_command_injection_blocked(session, base_url):
    # Оболонка обчислює $((6*7)) лише тоді, коли команда справді виконується.
    payload = "127.0.0.1; echo INJ_$((6*7))"
    r = session.post(f"{base_url}/commandi.php", data={"target": payload, "form": "submit"}, timeout=30)
    assert "INJ_42" not in r.text, "Друга команда оболонки виконалася на сервері"


# V5. Ін'єкція PHP-коду (CWE-95) — phpi.php ---------------------------------
def test_v5_php_code_injection_blocked(session, base_url):
    # Якщо рядок потрапляє в eval(), PHP обчислює вираз і виводить PHPI_42.
    payload = "'PHPI_'.(6*7)"
    r = session.get(f"{base_url}/phpi.php", params={"message": payload}, timeout=15)
    assert "PHPI_42" not in r.text, "Введений рядок виконано як PHP-код"


# V6. Включення довільного файлу (CWE-98 / CWE-22) — rlfi.php ----------------
def test_v6_local_file_inclusion_blocked(session, base_url):
    r = session.get(f"{base_url}/rlfi.php", params={"language": "/etc/passwd", "action": "go"}, timeout=15)
    assert "root:x:0:0" not in r.text, "Сторінка включила системний файл /etc/passwd"


def test_v6_allowed_language_still_works(session, base_url):
    r = session.get(f"{base_url}/rlfi.php", params={"language": "lang_en.php", "action": "go"}, timeout=15)
    assert r.status_code == 200
    assert "Unknown language" not in r.text, "Дозволена мова відхиляється помилково"
