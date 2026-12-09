"""Policy form widget."""

from __future__ import annotations

try:
    from PySide6.QtWidgets import (
        QCheckBox,
        QGridLayout,
        QLabel,
        QLineEdit,
        QSizePolicy,
        QSpinBox,
        QWidget,
    )
except ModuleNotFoundError as exc:  # pragma: no cover
    raise RuntimeError("PySide6 is required for the MasterKey desktop GUI.") from exc

from masterkey.policy.model import PasswordPolicy


class PolicyForm(QWidget):
    """Compact widget collecting the fields of a password policy."""

    def __init__(self) -> None:
        """Build the compact policy form with v1 defaults."""
        super().__init__()
        layout = QGridLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setHorizontalSpacing(8)
        layout.setVerticalSpacing(4)

        self.length = QSpinBox()
        self.length.setRange(8, 128)
        self.length.setValue(16)
        self.length.setFixedWidth(64)
        self.length.setToolTip("Total password length (8-128)")

        self.excluded = QLineEdit()
        self.excluded.setPlaceholderText("Excluded characters (optional)")
        self.excluded.setToolTip("Characters never used in generated passwords")

        self.upper_cb = QCheckBox("Uppercase")
        self.upper_cb.setChecked(True)
        self.upper_cb.setToolTip("Include uppercase letters")
        self.lower_cb = QCheckBox("Lowercase")
        self.lower_cb.setChecked(True)
        self.lower_cb.setToolTip("Include lowercase letters")
        self.digits_cb = QCheckBox("Digits")
        self.digits_cb.setChecked(True)
        self.digits_cb.setToolTip("Include digits")
        self.symbols_cb = QCheckBox("Symbols")
        self.symbols_cb.setChecked(True)
        self.symbols_cb.setToolTip("Include the v1 symbol set")

        self.min_upper = self._minimum_spin("Minimum uppercase characters")
        self.min_lower = self._minimum_spin("Minimum lowercase characters")
        self.min_digits = self._minimum_spin("Minimum digit characters")
        self.min_symbols = self._minimum_spin("Minimum symbol characters")

        layout.addWidget(QLabel("Length"), 0, 0)
        layout.addWidget(self.length, 0, 1)
        layout.addWidget(QLabel("Excluded"), 0, 2)
        layout.addWidget(self.excluded, 0, 3, 1, 3)

        layout.addWidget(self.upper_cb, 1, 0)
        layout.addWidget(QLabel("min"), 1, 1)
        layout.addWidget(self.min_upper, 1, 2)
        layout.addWidget(self.lower_cb, 1, 3)
        layout.addWidget(QLabel("min"), 1, 4)
        layout.addWidget(self.min_lower, 1, 5)

        layout.addWidget(self.digits_cb, 2, 0)
        layout.addWidget(QLabel("min"), 2, 1)
        layout.addWidget(self.min_digits, 2, 2)
        layout.addWidget(self.symbols_cb, 2, 3)
        layout.addWidget(QLabel("min"), 2, 4)
        layout.addWidget(self.min_symbols, 2, 5)
        layout.setColumnStretch(5, 1)

        # Keep the three compact rows at their natural height; never let the
        # Profiles tab stretch the policy editor vertically.
        self.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Maximum)

    @staticmethod
    def _minimum_spin(tooltip: str) -> QSpinBox:
        """Return one compact minimum-count spin box."""
        spin = QSpinBox()
        spin.setRange(0, 128)
        spin.setValue(1)
        spin.setFixedWidth(56)
        spin.setToolTip(tooltip)
        return spin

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

    def reset(self) -> None:
        """Restore the v1 defaults and drop any selected profile's policy."""
        self.set_policy(PasswordPolicy())
