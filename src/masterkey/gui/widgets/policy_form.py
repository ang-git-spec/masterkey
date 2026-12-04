"""Policy form widget."""

from __future__ import annotations

try:
    from PySide6.QtWidgets import QCheckBox, QFormLayout, QLineEdit, QSpinBox, QWidget
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc

from masterkey.policy.model import PasswordPolicy


class PolicyForm(QWidget):
    def __init__(self) -> None:
        super().__init__()
        layout = QFormLayout(self)
        self.length = QSpinBox()
        self.length.setRange(8, 128)
        self.length.setValue(16)
        self.upper = QCheckBox("Uppercase")
        self.upper.setChecked(True)
        self.lower = QCheckBox("Lowercase")
        self.lower.setChecked(True)
        self.digits = QCheckBox("Digits")
        self.digits.setChecked(True)
        self.symbols = QCheckBox("Symbols")
        self.symbols.setChecked(True)
        self.min_upper = QSpinBox(); self.min_upper.setRange(0, 128); self.min_upper.setValue(1)
        self.min_lower = QSpinBox(); self.min_lower.setRange(0, 128); self.min_lower.setValue(1)
        self.min_digits = QSpinBox(); self.min_digits.setRange(0, 128); self.min_digits.setValue(1)
        self.min_symbols = QSpinBox(); self.min_symbols.setRange(0, 128); self.min_symbols.setValue(1)
        self.excluded = QLineEdit()
        self.excluded.setPlaceholderText("Excluded characters (optional)")
        layout.addRow("Length", self.length)
        layout.addRow(self.upper)
        layout.addRow("Min upper", self.min_upper)
        layout.addRow(self.lower)
        layout.addRow("Min lower", self.min_lower)
        layout.addRow(self.digits)
        layout.addRow("Min digits", self.min_digits)
        layout.addRow(self.symbols)
        layout.addRow("Min symbols", self.min_symbols)
        layout.addRow("Excluded", self.excluded)

    def to_policy(self) -> PasswordPolicy:
        excluded = tuple(dict.fromkeys(ch for ch in self.excluded.text()))
        return PasswordPolicy(
            length=self.length.value(),
            upper=self.upper.isChecked(),
            lower=self.lower.isChecked(),
            digits=self.digits.isChecked(),
            symbols=self.symbols.isChecked(),
            min_upper=self.min_upper.value(),
            min_lower=self.min_lower.value(),
            min_digits=self.min_digits.value(),
            min_symbols=self.min_symbols.value(),
            excluded=excluded,
        )
