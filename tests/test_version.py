"""The version lives in two places (the package metadata and ``__version__``): the release workflow rewrites both."""
import tomllib
from pathlib import Path

from hap_gateway import __version__


def test_package_and_module_versions_agree() -> None:
    pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
    assert tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"] == __version__
