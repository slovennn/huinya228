from shadowtrace.core.client import AsyncHttpClient
from shadowtrace.core.limiter import ConcurrencyLimiter
from shadowtrace.core.proxy import ProxyRotator


def test_waf_detected_on_cloudflare_403():
    client = AsyncHttpClient()
    assert client.is_waf_block(403, "<title>Attention Required! | Cloudflare</title>")


def test_waf_not_detected_on_plain_404():
    client = AsyncHttpClient()
    assert not client.is_waf_block(404, "Not found")
    assert not client.is_waf_block(200, "cloudflare is mentioned in a blog post")


def test_proxy_rotator_round_robin_and_mark_bad():
    rotator = ProxyRotator(["1.1.1.1:80", "2.2.2.2:80"])
    assert rotator.total_count == 2
    first, second = rotator.get_proxy(), rotator.get_proxy()
    assert {first, second} == {"http://1.1.1.1:80", "http://2.2.2.2:80"}

    rotator.mark_bad("1.1.1.1:80")
    assert rotator.active_count == 1
    assert rotator.get_proxy() == "http://2.2.2.2:80"


def test_proxy_rotator_empty_and_from_file(tmp_path):
    assert ProxyRotator().get_proxy() is None
    f = tmp_path / "p.txt"
    f.write_text("# comment\n\n3.3.3.3:8080\nsocks5://4.4.4.4:1080\n", encoding="utf-8")
    rotator = ProxyRotator.from_file(f)
    assert rotator.total_count == 2
    assert ProxyRotator.from_file(tmp_path / "missing.txt").total_count == 0


async def test_limiter_releases_slot():
    limiter = ConcurrencyLimiter(max_concurrent=1)
    async with limiter:
        assert limiter.locked
    assert not limiter.locked
