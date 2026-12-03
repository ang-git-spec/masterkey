"""Deterministic password construction (``pwdgen-v1``).

The generator is a pure function of ``K_gen``, the algorithm version, the canonical
service and account bytes, and the canonical policy bytes. It uses no time, locale,
filesystem state, environment variables, or randomness.

Category slots are filled first from their category's allowed set, then ``any`` slots are
filled from the sorted union of enabled sets, and the result is shuffled with
Fisher-Yates. The shuffle preserves the multiset, so category minimums always survive.
"""

from __future__ import annotations

from dataclasses import dataclass

from masterkey.constants import (
    ALGORITHM_VERSION_V1,
    CATEGORY_ORDER,
    POLICY_MAX_LENGTH,
    POLICY_MIN_LENGTH,
    STREAM_PHASE_FILL,
    STREAM_PHASE_SHUFFLE,
)
from masterkey.errors import UnsupportedVersionError
from masterkey.generation.context import GenerationRequest, encode_context
from masterkey.generation.stream import KeyStream
from masterkey.identity.canonicalize import canonicalize_account, canonicalize_service
from masterkey.keyfile.format import Keyfile
from masterkey.keyfile.service import derive_generation_key
from masterkey.policy.encoding import decode_policy, encode_policy
from masterkey.policy.model import PasswordPolicy
from masterkey.policy.validation import allowed_set, union_allowed_set
from masterkey.profiles.model import ServiceProfile
from masterkey.secrets import Passphrase
from masterkey.versioning import ensure_algorithm_version


@dataclass(frozen=True)
class GeneratedPassword:
    """Transient generated password.

    Attributes:
        value: ASCII string of 8-128 characters. Never persisted, logged, or cached.
    """

    value: str

    def __post_init__(self) -> None:
        """Validate the ASCII and length constraints."""
        if not isinstance(self.value, str):
            raise TypeError("generated password must be str")
        if not (POLICY_MIN_LENGTH <= len(self.value) <= POLICY_MAX_LENGTH):
            raise ValueError("generated password length out of range")
        try:
            self.value.encode("ascii")
        except UnicodeEncodeError as exc:  # pragma: no cover - defensive
            raise ValueError("generated password must be ASCII") from exc

    def __repr__(self) -> str:
        """Return a redacted representation that never contains the password."""
        return "GeneratedPassword(<redacted>)"


@dataclass(frozen=True)
class GenerationTrace:
    """Internal intermediate values for vector and unit tests.

    Attributes:
        pre_shuffle: Characters in slot order before the Fisher-Yates shuffle.
        password: Final shuffled password.
        fill_words: Keystream words consumed by the fill phase.
        shuffle_words: Keystream words consumed by the shuffle phase.
    """

    pre_shuffle: str
    password: str
    fill_words: tuple[int, ...]
    shuffle_words: tuple[int, ...]

    def __repr__(self) -> str:
        """Return a redacted representation without the password."""
        return "GenerationTrace(<redacted>)"


def _build_slots(policy: PasswordPolicy, fill: KeyStream) -> list[str]:
    """Fill category slots and ``any`` slots in the documented order."""
    allowed = {name: allowed_set(policy, name) for name in policy.enabled_categories}
    union = union_allowed_set(policy)
    minimums = policy.minimums

    slots: list[str] = []
    for name in CATEGORY_ORDER:
        characters = allowed.get(name)
        if characters is None:
            continue
        for _ in range(minimums[name]):
            slots.append(characters[fill.uniform_index(len(characters))])

    remaining = policy.length - len(slots)
    for _ in range(remaining):
        slots.append(union[fill.uniform_index(len(union))])
    return slots


def _shuffle(slots: list[str], shuffle: KeyStream) -> None:
    """Shuffle ``slots`` in place with Fisher-Yates using shuffle-phase words."""
    for index in range(len(slots) - 1, 0, -1):
        swap = shuffle.uniform_index(index + 1)
        slots[index], slots[swap] = slots[swap], slots[index]


def _generate_with_trace(request: GenerationRequest) -> GenerationTrace:
    """Generate a password and return intermediate values for tests.

    Parameters:
        request: Validated internal generation request.

    Returns:
        The pre-shuffle slots, final password, and consumed stream words.
    """
    if not isinstance(request, GenerationRequest):
        raise TypeError("request must be a GenerationRequest")

    policy = decode_policy(request.policy_canonical)
    ctx = encode_context(request)
    fill = KeyStream(request.k_gen, ctx, STREAM_PHASE_FILL)
    shuffle = KeyStream(request.k_gen, ctx, STREAM_PHASE_SHUFFLE)

    slots = _build_slots(policy, fill)
    pre_shuffle = "".join(slots)
    _shuffle(slots, shuffle)
    password = "".join(slots)
    return GenerationTrace(
        pre_shuffle=pre_shuffle,
        password=password,
        fill_words=tuple(fill.consumed),
        shuffle_words=tuple(shuffle.consumed),
    )


def _generate_from_request(request: GenerationRequest) -> GeneratedPassword:
    """Generate a password from an internal request (test-only seam).

    This function is internal. It is not exported from ``masterkey`` and MUST NOT be
    called by the GUI or by application code. Application code uses
    :func:`generate_password`, which authenticates both secrets first.

    Parameters:
        request: Validated internal generation request.

    Returns:
        The generated password.
    """
    return GeneratedPassword(_generate_with_trace(request).password)


def generate_password(
    keyfile: Keyfile,
    passphrase: Passphrase,
    profile: ServiceProfile,
) -> GeneratedPassword:
    """Verify both secrets and generate a deterministic password.

    Parameters:
        keyfile: Parsed ``Keyfile`` value.
        passphrase: Master passphrase.
        profile: In-memory ``ServiceProfile`` describing service, account, policy, and
            algorithm version.

    Returns:
        The generated password. It is transient and is never persisted or logged.

    Raises:
        UnsupportedVersionError: If the algorithm version is not supported.
        IdentifierError: If an identifier is invalid.
        PolicyError: If the policy is invalid.
        KeyfileIntegrityError: If the keyfile integrity tag does not match.
        AuthenticationError: If the passphrase and keyfile do not match.
        TypeError: If an argument has the wrong type.
    """
    if not isinstance(keyfile, Keyfile):
        raise TypeError("keyfile must be a Keyfile")
    if not isinstance(passphrase, Passphrase):
        raise TypeError("passphrase must be a Passphrase")
    if not isinstance(profile, ServiceProfile):
        raise TypeError("profile must be a ServiceProfile")

    if profile.algorithm_version != ALGORITHM_VERSION_V1:
        raise UnsupportedVersionError()
    ensure_algorithm_version(profile.algorithm_version)

    service_canonical = canonicalize_service(profile.service)
    account_canonical = canonicalize_account(profile.account)
    policy_canonical = encode_policy(profile.policy)

    k_gen = derive_generation_key(keyfile, passphrase)
    request = GenerationRequest(
        k_gen=k_gen,
        algorithm_version=profile.algorithm_version,
        service_canonical=service_canonical,
        account_canonical=account_canonical,
        policy_canonical=policy_canonical,
    )
    return _generate_from_request(request)
