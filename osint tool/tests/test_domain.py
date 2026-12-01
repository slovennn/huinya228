from shadowtrace.modules.domain import DomainReconModule


class FakeClient:
    def __init__(self, responses):
        self.responses = responses

    async def fetch(self, url, **kwargs):
        return self.responses.get(url, (0, ""))


async def test_endpoint_found_for_plain_text():
    client = FakeClient({"https://a.test/robots.txt": (200, "User-agent: *")})
    result = await DomainReconModule(client)._check_web_endpoint("a.test", "/robots.txt", "Robots")
    assert result.status == "FOUND" and result.url == "https://a.test/robots.txt"


async def test_endpoint_html_page_is_not_found():
    client = FakeClient({"https://a.test/robots.txt": (200, "<html><body>SPA</body></html>")})
    result = await DomainReconModule(client)._check_web_endpoint("a.test", "/robots.txt", "Robots")
    assert result.status == "NOT_FOUND"


async def test_endpoint_network_error():
    result = await DomainReconModule(FakeClient({}))._check_web_endpoint("a.test", "/x", "X")
    assert result.status == "ERROR" and result.response_time >= 0
