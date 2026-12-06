"""Placeholder/section views used until feature views are fully wired."""

from __future__ import annotations

try:
    from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc


class PlaceholderView(QWidget):
    """Simple titled section used until a feature view is fully wired."""

    def __init__(self, title: str, body: str) -> None:
        """Build the placeholder.

        Parameters:
            title: Section title.
            body: Explanatory body text.
        """
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(f"<h2>{title}</h2>"))
        layout.addWidget(QLabel(body))
        layout.addStretch(1)
