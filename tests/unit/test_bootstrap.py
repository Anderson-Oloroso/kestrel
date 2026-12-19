"""Pruebas smoke iniciales para verificar el bootstrap del paquete Kestrel."""

import kestrel


def test_package_version_is_defined() -> None:
    """Verifica que el paquete expone una versión semántica válida."""
    assert kestrel.__version__ == "0.1.0"
