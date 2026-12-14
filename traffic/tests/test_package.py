import netsentinel_traffic


def test_package_imports_and_has_version() -> None:
    assert netsentinel_traffic.__version__ == "0.1.0"
