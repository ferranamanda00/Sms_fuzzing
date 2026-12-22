#!/usr/bin/env python3
"""Utilidades comunes de consola para el detector SMS.

Incluye detección de terminal interactiva, colores ANSI (con soporte Windows),
menú de selección con flechas usando solo la biblioteca estándar, escaneo de
carpetas de capturas y utilidades para emitir JSON.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any, Callable, List, Optional

ROOT = Path(__file__).resolve().parents[1]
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
OUTPUT_TEXT = "text"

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


def add_output_format_args(parser) -> None:
    """Añade --json y --no-json a un subcomando argparse."""
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--json",
        dest="output_format",
        action="store_const",
        const=OUTPUT_JSON,
        help="Mostrar los resultados en JSON por stdout",
    )
    group.add_argument(
        "--no-json",
        dest="output_format",
        action="store_const",
        const=OUTPUT_TEXT,
        help="Mostrar los resultados en texto legible (si no se pasa --json ni --no-json y la terminal es interactiva, se muestra un menú con flechas; en pipes/tests se usa texto)",
    )
    parser.set_defaults(output_format=None)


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


def _read_key() -> str:
    """Lee una tecla y la normaliza: up, down, enter, esc o carácter."""
    if os.name == "nt":
        import msvcrt

        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            second = msvcrt.getwch()
            if second == "H":
                return "up"
            if second == "P":
                return "down"
            return "other"
        if ch == "\x1b":
            if msvcrt.kbhit():
                first = msvcrt.getwch()
                if first in ("[", "O") and msvcrt.kbhit():
                    final = msvcrt.getwch()
                    if final == "A":
                        return "up"
                    if final == "B":
                        return "down"
            return "esc"
        if ch in ("\r", "\n"):
            return "enter"
        if ch == "\x03":
            raise KeyboardInterrupt
        return ch.lower()

    import select
    import termios
    import tty

    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        data = os.read(fd, 1)
        if data == b"\x1b":
            ready, _, _ = select.select([fd], [], [], 0.05)
            if ready:
                seq = os.read(fd, 2)
                if seq in (b"[A", b"OA"):
                    return "up"
                if seq in (b"[B", b"OB"):
                    return "down"
            return "esc"
        if data in (b"\r", b"\n"):
            return "enter"
        if data == b"\x03":
            raise KeyboardInterrupt
        return data.decode("utf-8", "ignore").lower()
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def choose_output_mode(
    *,
    interactive: Optional[bool] = None,
    key_reader: Optional[Callable[[], str]] = None,
    stream=None,
) -> str:
    """Menú con flechas: JSON preseleccionado; Esc devuelve texto."""
    if interactive is None:
        interactive = is_interactive()
    if not interactive:
        return OUTPUT_TEXT

    stream = stream if stream is not None else sys.stdout
    pal = Palette(colors_enabled(stream))
    stream_is_tty = bool(getattr(stream, "isatty", lambda: False)())
    options = [(OUTPUT_JSON, "JSON"), (OUTPUT_TEXT, "Texto legible")]
    index = 0
    reader = key_reader or _read_key

    def draw(first: bool = False) -> None:
        lines = [f"{pal.cyan('◆')} {pal.bold('¿Cómo quieres los resultados?')}"]
        for i, (_value, label) in enumerate(options):
            if i == index:
                marker = pal.cyan("❯")
                text = pal.cyan(label) if pal.enabled else label
                lines.append(f"  {marker} {text}")
            else:
                lines.append(f"    {pal.dim(label)}")
        if stream_is_tty:
            if not first:
                stream.write(f"\x1b[{len(lines)}A")
            for line in lines:
                stream.write("\r\x1b[2K" + line + "\n")
        else:
            for line in lines:
                stream.write(line + "\n")
        stream.flush()

    if stream_is_tty:
        stream.write("\x1b[?25l")
        stream.flush()
    try:
        try:
            draw(first=True)
            while True:
                key = reader()
                if key == "up":
                    index = (index - 1) % len(options)
                    draw()
                elif key == "down":
                    index = (index + 1) % len(options)
                    draw()
                elif key == "enter":
                    return options[index][0]
                elif key == "esc":
                    return OUTPUT_TEXT
                elif key in ("y", "s"):
                    return OUTPUT_JSON
                elif key == "n":
                    return OUTPUT_TEXT
        except (ImportError, OSError, AttributeError, EOFError):
            try:
                answer = input("¿Mostrar los resultados en JSON? (y/n) [Y]: ")
            except EOFError:
                return OUTPUT_TEXT
            return OUTPUT_TEXT if answer.strip().lower() in ("n", "no") else OUTPUT_JSON
    finally:
        if stream_is_tty:
            stream.write("\x1b[?25h")
            stream.flush()


def determine_output_mode(
    args: Any,
    *,
    interactive: Optional[bool] = None,
    key_reader: Optional[Callable[[], str]] = None,
    stream=None,
) -> str:
    """Flags --json/--no-json > menú interactivo > texto por defecto."""
    mode = getattr(args, "output_format", None)
    if mode in (OUTPUT_JSON, OUTPUT_TEXT):
        return mode
    if interactive is None:
        interactive = is_interactive()
    if not interactive:
        return OUTPUT_TEXT
    return choose_output_mode(
        interactive=True, key_reader=key_reader, stream=stream
    )


def emit_json(data: Any, stream=None) -> None:
    """Escribe JSON válido por stdout (sin adornos ni colores)."""
    stream = stream if stream is not None else sys.stdout
    stream.write(json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    stream.flush()
