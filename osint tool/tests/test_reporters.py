import json

from shadowtrace.models.target import ScanResult
from shadowtrace.reporters import export_html, export_json


def sample():
    return [
        ScanResult(category="username", target="bob", site_name="A", status="FOUND",
                   url="https://a.test/bob", http_code=200),
        ScanResult(category="username", target="bob", site_name="B", status="NOT_FOUND"),
    ]


def test_export_json(tmp_path):
    path = export_json("bob", sample(), tmp_path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["found"] == 1 and data["total"] == 2
    assert path.name.startswith("username_bob_")


def test_export_html_escapes_target(tmp_path):
    results = sample()
    path = export_html("<script>x</script>", results, tmp_path)
    html = path.read_text(encoding="utf-8")
    assert "<script>x</script>" not in html and "&lt;script&gt;" in html
    assert "https://a.test/bob" in html
