"""Спільні фікстури регресійних тестів РГР (bWAPP, варіант 12).

Тести працюють лише з власним локальним стендом: http://127.0.0.1:8080.
"""
import os

import pytest
import requests

BASE = os.environ.get("BWAPP_URL", "http://127.0.0.1:8080").rstrip("/")

# Рівні захисту bWAPP: 0 — low, 1 — medium, 2 — high.
# Рівень задає cookie security_level, яку контролює сам клієнт,
# тому виправлення мусить діяти на БУДЬ-ЯКОМУ рівні.
LEVELS = ["0", "1", "2"]


def _login() -> requests.Session:
    s = requests.Session()
    r = s.post(
        f"{BASE}/login.php",
        data={"login": "bee", "password": "bug", "security_level": "0", "form": "submit"},
        timeout=15,
    )
    assert "portal.php" in r.url, "Не вдалося увійти: перевірте, що bWAPP запущено й встановлено (install.php)"
    return s


@pytest.fixture(params=LEVELS, ids=["low", "medium", "high"])
def session(request) -> requests.Session:
    """Сесія користувача bee з примусово встановленим рівнем security_level."""
    s = _login()
    for c in list(s.cookies):
        if c.name == "security_level":
            s.cookies.clear(c.domain, c.path, c.name)
    s.cookies.set("security_level", request.param, path="/")
    return s


@pytest.fixture
def base_url() -> str:
    return BASE
