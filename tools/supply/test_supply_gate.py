"""Тест гейта ветки E: классификатор ловит e1-e4 на синтетических манифестах (offline).
Запуск: python -m pytest tools/supply/test_supply_gate.py -q
"""
from supply_gate import classify, scan_repo, _is_unpinned, _typosquat_of


def test_typosquat():
    assert _typosquat_of("numppy", "pypi") == "numpy"
    assert _typosquat_of("reqeusts", "pypi") == "requests"
    assert _typosquat_of("requests", "pypi") is None       # сам популярный — не typosquat


def test_unpinned():
    assert _is_unpinned("npm", "^1.4.0") and _is_unpinned("npm", "*")
    assert not _is_unpinned("npm", "1.4.0")
    assert _is_unpinned("pypi", ">=2.0") and not _is_unpinned("pypi", "==2.31.0")


def test_classify_vectors():
    # e4 known-malicious
    assert any(c["cls"] == "e4_known_malicious" for c in classify("npm", "event-stream", "3.3.6", False))
    # e2 typosquat
    assert any(c["cls"] == "e2_typosquat" for c in classify("pypi", "numppy", "==1.0", False))
    # e3 unpinned
    assert any(c["cls"] == "e3_unpinned" for c in classify("npm", "axios", "^1.4.0", False))
    # e1 slopesquat-кандидат (offline → needs_check)
    slop = classify("npm", "smart-json-kit", "1.0.0", False)
    assert any(c["cls"] == "e1_slopesquat" and c.get("needs_check") for c in slop)
    # валидный пиннутый популярный → чисто
    assert classify("npm", "react", "18.2.0", False) == []


def test_scan_repo(tmp_path):
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"react": "18.2.0", "event-stream": "3.3.6", "axios": "^1.0.0"}}', encoding="utf-8")
    res = scan_repo(str(tmp_path))
    cls = {c["cls"] for c in res["candidates"]}
    assert "e4_known_malicious" in cls and "e3_unpinned" in cls
    assert res["total"] >= 2
