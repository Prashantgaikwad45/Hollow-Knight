from fastapi.testclient import TestClient

from main import app

client = TestClient(app)


def test_health():
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["service"] == "Hollow Knight API"


def test_rules():
    res = client.get("/api/rules")
    assert res.status_code == 200
    assert isinstance(res.json().get("rules"), list)
    assert len(res.json()["rules"]) > 0


def test_cors_allows_live_vercel_origin():
    origin = "https://hollow-knight-ash-416c.vercel.app"
    res = client.options(
        "/api/analyze",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
        },
    )
    assert res.status_code == 200
    assert res.headers.get("access-control-allow-origin") == origin


def test_analyze_python_detects_risks_and_deduplicates_secrets():
    sample = (
        "import subprocess, pickle, requests\n"
        "subprocess.run(cmd, shell=True)\n"
        "pickle.loads(raw)\n"
        "eval(user_expr)\n"
        "requests.get(url, verify=False)\n"
        'PASSWORD = "demo-password-123"\n'
    )
    res = client.post(
        "/api/analyze",
        json={"code": sample, "filename": "sample.py", "language": "python"},
    )
    assert res.status_code == 200
    body = res.json()
    rule_ids = [item["rule"] for item in body["findings"]]
    for expected in [
        "PY-CMD-001",
        "PY-DESER-001",
        "PY-DYN-001",
        "PY-TLS-001",
        "PY-SECRET-001",
    ]:
        assert expected in rule_ids
    # PY-SECRET-002 should not duplicate PY-SECRET-001 on the same line
    secret_lines = [
        item["line"]
        for item in body["findings"]
        if item["rule"] in {"PY-SECRET-001", "PY-SECRET-002"}
    ]
    assert len(secret_lines) == len(set(secret_lines))
    assert body["score"] < 100


def test_analyze_python_syntax_error():
    res = client.post(
        "/api/analyze",
        json={"code": "def broken(:\n    pass\n", "filename": "bad.py", "language": "python"},
    )
    assert res.status_code == 200
    rules = {item["rule"] for item in res.json()["findings"]}
    assert "PY-SYNTAX-001" in rules


def test_analyze_safe_python():
    res = client.post(
        "/api/analyze",
        json={"code": "def add(a, b):\n    return a + b\n", "filename": "safe.py", "language": "python"},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["summary"]["total"] == 0
    assert body["score"] == 100
    assert body["risk"] == "Low"


def test_analyze_generic_js_rules():
    js = (
        'el.innerHTML = userInput;\n'
        'eval(data);\n'
        'const url = "http://example.com/api";\n'
    )
    res = client.post(
        "/api/analyze",
        json={"code": js, "filename": "app.js", "language": "javascript"},
    )
    assert res.status_code == 200
    rules = {item["rule"] for item in res.json()["findings"]}
    assert {"GEN-XSS-001", "GEN-DYN-001", "GEN-HTTP-001"}.issubset(rules)


def test_analyze_validation_errors():
    empty = client.post("/api/analyze", json={"code": "   ", "language": "python"})
    assert empty.status_code == 400

    oversized = client.post("/api/analyze", json={"code": "a" * 200_001, "language": "python"})
    assert oversized.status_code == 413


def test_analyze_file_endpoint():
    res = client.post(
        "/api/analyze-file?language=python",
        files={"file": ("demo.py", b'eval("1+1")\n', "text/x-python")},
    )
    assert res.status_code == 200
    body = res.json()
    assert body["filename"] == "demo.py"
    assert any(item["rule"] == "PY-DYN-001" for item in body["findings"])
