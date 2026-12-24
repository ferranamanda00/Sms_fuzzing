#!/usr/bin/env python3
"""Utilidades comunes de consola para el detector SMS.

Incluye detección de terminal interactiva, colores ANSI (con soporte Windows),
escaneo de carpetas de capturas y utilidades para emitir JSON.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, List, Optional

def _application_root() -> Path:
    """Raíz de la aplicación: directorio actual si es un ejecutable congelado."""
    if getattr(sys, "frozen", False):
        return Path.cwd()
    return Path(__file__).resolve().parents[1]


ROOT = _application_root()
DEFAULT_CAPTURES_DIR = ROOT / "capturas"
CAPTURE_SUFFIXES = {".pcap", ".pcapng"}
CAPTURE_MAGICS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}

OUTPUT_JSON = "json"

_WINDOWS_VT_ENABLED = False


def _enable_windows_ansi() -> None:
    """Activa el procesamiento de secuencias ANSI en consolas Windows."""
    global _WINDOWS_VT_ENABLED
    if _WINDOWS_VT_ENABLED or os.name != "nt":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            handle = kernel32.GetStdHandle(handle_id)
            if handle in (0, -1, None):
                continue
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass
    _WINDOWS_VT_ENABLED = True


def colors_enabled(stream=None) -> bool:
    stream = stream if stream is not None else sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    isatty = getattr(stream, "isatty", lambda: False)()
    if not isatty:
        return False
    if os.name == "nt":
        _enable_windows_ansi()
    return True


class Palette:
    """Aplica colores ANSI respetando si la salida es interactiva."""

    def __init__(self, enabled: bool):
        self.enabled = bool(enabled)

    def _wrap(self, code: str, text: Any) -> str:
        value = str(text)
        if not self.enabled:
            return value
        return f"\x1b[{code}m{value}\x1b[0m"

    def bold(self, text: Any) -> str:
        return self._wrap("1", text)

    def dim(self, text: Any) -> str:
        return self._wrap("2", text)

    def red(self, text: Any) -> str:
        return self._wrap("31", text)

    def green(self, text: Any) -> str:
        return self._wrap("32", text)

    def yellow(self, text: Any) -> str:
        return self._wrap("33", text)

    def cyan(self, text: Any) -> str:
        return self._wrap("36", text)

    def bright_red(self, text: Any) -> str:
        return self._wrap("91", text)


def is_interactive() -> bool:
    """Devuelve True si stdin y stdout son una terminal interactiva."""
    stdin_tty = bool(getattr(sys.stdin, "isatty", lambda: False)())
    stdout_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
    return stdin_tty and stdout_tty


def resolve_capture_dir(value: Optional[str]) -> Path:
    """Resuelve la carpeta de capturas; por defecto la del repositorio."""
    if value:
        return Path(value).expanduser()
    return DEFAULT_CAPTURES_DIR


def list_capture_files(directory: Path) -> List[Path]:
    """Lista los .pcap/.pcapng de una carpeta ordenados por nombre."""
    if not directory.exists():
        raise FileNotFoundError(f"No existe la carpeta de capturas: {directory}")
    if not directory.is_dir():
        raise NotADirectoryError(f"La ruta no es una carpeta: {directory}")
    files = sorted(
        (
            p
            for p in directory.iterdir()
            if p.is_file() and p.suffix.lower() in CAPTURE_SUFFIXES
        ),
        key=lambda p: p.name.lower(),
    )
    if not files:
        raise FileNotFoundError(
            f"No se encontraron archivos .pcap o .pcapng en: {directory}"
        )
    return files


def capture_format_error(path: Path) -> Optional[str]:
    """Valida la cabecera mágica de un PCAP/PCAPNG; None si es válido."""
    if path.suffix.lower() not in CAPTURE_SUFFIXES:
        return None
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        return f"no se pudo leer el archivo: {exc}"
    if len(magic) < 4 or magic not in CAPTURE_MAGICS:
        return "formato PCAP/PCAPNG no reconocido"
    return None


def determine_output_mode(
    args: Any,
    *,
    interactive: Optional[bool] = None,
    key_reader: Optional[Callable[[], str]] = None,
    stream=None,
) -> str:
    """La salida es siempre JSON guardado en archivo (no hay menú ni texto)."""
    return OUTPUT_JSON


def emit_json(data: Any, stream=None) -> None:
    """Escribe JSON válido por un stream (utilidad para otras integraciones)."""
    stream = stream if stream is not None else sys.stdout
    stream.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    stream.flush()
