from PIL import Image

from shadowtrace.modules.metadata import MetadataReconModule, _to_degrees, extract_exif


class _NoClient:
    pass


def test_to_degrees():
    assert _to_degrees((50, 30, 0), "N") == 50.5
    assert _to_degrees((30, 0, 0), "W") == -30.0
    assert _to_degrees("bad", "N") is None


def test_extract_exif_without_tags(tmp_path):
    path = tmp_path / "a.png"
    Image.new("RGB", (4, 3)).save(path)
    info = extract_exif(path)
    assert info["size"] == [4, 3] and info["tags"] == {} and "gps" not in info


async def test_run_missing_file(tmp_path):
    results = await MetadataReconModule(_NoClient()).run(str(tmp_path / "nope.jpg"))
    assert results[0].status == "ERROR"


async def test_run_clean_image_not_found(tmp_path):
    path = tmp_path / "a.png"
    Image.new("RGB", (2, 2)).save(path)
    results = await MetadataReconModule(_NoClient()).run(str(path))
    assert results[0].status == "NOT_FOUND"
