"""Help / limitations view."""

from __future__ import annotations

try:
    from PySide6.QtWidgets import QLabel, QVBoxLayout, QWidget
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc

LIMITATIONS = """<h3>Security limitations (summary)</h3>
<ul>
<li>Local-first only: no cloud, no network, no telemetry.</li>
<li>Two secrets required: master passphrase + keyfile.</li>
<li>No recovery without required secrets and compatible encrypted backup.</li>
<li>Not protection against compromised OS, malware, keyloggers, or screen capture.</li>
<li>Clipboard clearing and UI clearing are best-effort; not guaranteed on all platforms.</li>
<li>Independent cryptographic/source-code security review is still pending.</li>
</ul>
"""


class HelpView(QWidget):
    """Widget showing the documented security limitations."""

    def __init__(self) -> None:
        """Build the help view."""
        super().__init__()
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel(LIMITATIONS))
        layout.addStretch(1)
