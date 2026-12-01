import json

import pytest

from shadowtrace.models.target import SiteSignature
from shadowtrace.modules.username import UsernameReconModule


class FakeClient:
    def __init__(self, responses):
        self.responses = responses

    async def fetch(self, url, **kwargs):
        return self.responses.get(url, (0, ""))


def make_sites(tmp_path):
    path = tmp_path / "sites.json"
    path.write_text(
        json.dumps(
            {
                "sites": [
                    {"name": "A", "url_template": "https://a.test/{}", "check_type": "status_code"},
                    {
                        "name": "B",
                        "url_template": "https://b.test/{}",
                        "check_type": "message",
                        "error_message": "No such user",
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    return path


def test_is_profile_found_status_code():
    site = SiteSignature(name="A", url_template="https://a/{}", check_type="status_code")
    assert UsernameReconModule.is_profile_found(site, 200, "")
    assert not UsernameReconModule.is_profile_found(site, 404, "")


def test_is_profile_found_message():
    site = SiteSignature(
        name="B", url_template="https://b/{}", check_type="message", error_message="No such user"
    )
    assert UsernameReconModule.is_profile_found(site, 200, "profile page")
    assert not UsernameReconModule.is_profile_found(site, 200, "No such user")
    assert not UsernameReconModule.is_profile_found(site, 500, "profile page")


async def test_run_classifies_results(tmp_path):
    client = FakeClient(
        {
            "https://a.test/bob": (200, "ok"),
            "https://b.test/bob": (403, "[BLOCKED_BY_WAF]"),
        }
    )
    module = UsernameReconModule(client, signatures_path=make_sites(tmp_path))
    results = {r.site_name: r for r in await module.run("bob")}
    assert results["A"].status == "FOUND" and results["A"].url == "https://a.test/bob"
    assert results["B"].status == "BLOCKED"


async def test_network_error_marked_error(tmp_path):
    module = UsernameReconModule(FakeClient({}), signatures_path=make_sites(tmp_path))
    results = await module.run("bob")
    assert {r.status for r in results} == {"ERROR"}


def test_bundled_signatures_are_valid():
    module = UsernameReconModule(FakeClient({}))
    assert len(module.sites) >= 10


def test_unknown_signature_type_rejected():
    with pytest.raises(ValueError):
        SiteSignature(name="x", url_template="https://x/{}", check_type="bogus")
