import netsentinel_ml


def test_package_imports_and_has_version() -> None:
    assert netsentinel_ml.__version__ == "0.1.0"
