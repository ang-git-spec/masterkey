"""Policy form widget."""

from __future__ import annotations

try:
    from PySide6.QtWidgets import QCheckBox, QFormLayout, QLineEdit, QSpinBox, QWidget
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc

from masterkey.policy.model import PasswordPolicy


class PolicyForm(QWidget):
    """Widget collecting the fields of a password policy."""

    def __init__(self) -> None:
        """Build the policy form with v1 defaults."""
        super().__init__()
        layout = QFormLayout(self)
        self.length = QSpinBox()
        self.length.setRange(8, 128)
        self.length.setValue(16)

        self.upper_cb = QCheckBox("Uppercase")
        self.upper_cb.setChecked(True)
        self.lower_cb = QCheckBox("Lowercase")
        self.lower_cb.setChecked(True)
        self.digits_cb = QCheckBox("Digits")
        self.digits_cb.setChecked(True)
        self.symbols_cb = QCheckBox("Symbols")
        self.symbols_cb.setChecked(True)

        self.min_upper = QSpinBox()
        self.min_upper.setRange(0, 128)
        self.min_upper.setValue(1)
        self.min_lower = QSpinBox()
        self.min_lower.setRange(0, 128)
        self.min_lower.setValue(1)
        self.min_digits = QSpinBox()
        self.min_digits.setRange(0, 128)
        self.min_digits.setValue(1)
        self.min_symbols = QSpinBox()
        self.min_symbols.setRange(0, 128)
        self.min_symbols.setValue(1)

        self.excluded = QLineEdit()
        self.excluded.setPlaceholderText("Excluded characters (optional)")

        layout.addRow("Length", self.length)
        layout.addRow(self.upper_cb)
        layout.addRow("Min upper", self.min_upper)
        layout.addRow(self.lower_cb)
        layout.addRow("Min lower", self.min_lower)
        layout.addRow(self.digits_cb)
        layout.addRow("Min digits", self.min_digits)
        layout.addRow(self.symbols_cb)
        layout.addRow("Min symbols", self.min_symbols)
        layout.addRow("Excluded", self.excluded)

    def to_policy(self) -> PasswordPolicy:
        """Return the policy described by the current form values."""
        excluded = tuple(dict.fromkeys(ch for ch in self.excluded.text()))
        return PasswordPolicy(
            length=self.length.value(),
            upper=self.upper_cb.isChecked(),
            lower=self.lower_cb.isChecked(),
            digits=self.digits_cb.isChecked(),
            symbols=self.symbols_cb.isChecked(),
            min_upper=self.min_upper.value(),
            min_lower=self.min_lower.value(),
            min_digits=self.min_digits.value(),
            min_symbols=self.min_symbols.value(),
            excluded=excluded,
        )

    def set_policy(self, policy: PasswordPolicy) -> None:
        """Populate the form from an existing policy.

        Parameters:
            policy: The policy to display for editing.
        """
        self.length.setValue(policy.length)
        self.upper_cb.setChecked(policy.upper)
        self.lower_cb.setChecked(policy.lower)
        self.digits_cb.setChecked(policy.digits)
        self.symbols_cb.setChecked(policy.symbols)
        self.min_upper.setValue(policy.min_upper)
        self.min_lower.setValue(policy.min_lower)
        self.min_digits.setValue(policy.min_digits)
        self.min_symbols.setValue(policy.min_symbols)
        self.excluded.setText("".join(policy.excluded))
