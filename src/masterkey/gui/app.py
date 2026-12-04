"""Application entry point for the MasterKey desktop GUI.

Local-only. No network, no telemetry, no secret persistence.
"""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    """Start the PySide6 application.

    Returns:
        Process exit code.

    Raises:
        RuntimeError: if PySide6 is not available in the runtime environment.
    """
    try:
        from PySide6.QtWidgets import QApplication
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "PySide6 is required to run the MasterKey desktop application. "
            "Install the approved desktop dependency in the authorized environment."
        ) from exc

    from masterkey.gui.main_window import MainWindow
    from masterkey.gui.state import AppState

    app = QApplication(sys.argv if argv is None else [sys.argv[0], *argv])
    app.setApplicationName("MasterKey")
    app.setOrganizationName("MasterKey")
    state = AppState()
    window = MainWindow(state=state)
    window.show()
    exit_code = int(app.exec())
    # Defense in depth: clear sensitive in-memory UI/session state on exit.
    state.clear_sensitive()
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
