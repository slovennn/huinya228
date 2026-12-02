import pytest

from shadowtrace.cli import build_parser, select_mode


def test_select_mode():
    args = build_parser().parse_args(["-d", "example.com"])
    assert select_mode(args) == ("domain", "example.com")
    args = build_parser().parse_args(["--dns", "example.com", "-p", "proxies.txt"])
    assert select_mode(args) == ("dns", "example.com")


def test_target_required_and_exclusive():
    with pytest.raises(SystemExit):
        build_parser().parse_args([])
    with pytest.raises(SystemExit):
        build_parser().parse_args(["-u", "bob", "-d", "example.com"])
