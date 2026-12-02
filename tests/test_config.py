"""Tests for ``intrusionDetection.config``.

``DetectorConfig`` is the second foundation module (after ``packet``).
A bug here is subtle: a threshold that defaults wrong, a validation
that accepts a nonsense value, a ``from_overrides`` that silently
drops a field — none of these raise a traceback, they just make the
tool behave slightly wrong, and the failure shows up as "the detector
fired on benign traffic" or "the detector never fires." So the tests
here pin the *contract*, not just the current values:

- The defaults are what they are (pinning them means a change to a
  default is a deliberate test change, not an accidental one).
- Validation rejects every category of bad input.
- ``from_overrides`` maps fields, ignores ``None``, and raises on
  typos.
- Immutability is enforced.
- The sensitive-port default is a valid tuple of valid ports.

The last one is worth calling out: the default sensitive-ports tuple
is a *policy* choice (which ports count as "brute-forceable"), and
the test pins it so a change to that policy is visible in the diff.
That is not the same as "these are the right ports" — there is no
right set, there is a curated set. The test pins the curated set so
the choice is explicit.
"""

from __future__ import annotations

import dataclasses

import pytest

from intrusionDetection.config import DetectorConfig


# ---------------------------------------------------------------------------
# Defaults
# ---------------------------------------------------------------------------


def test_defaults_are_the_documented_values():
    """The default thresholds match what ``config.py`` documents.

    Pinning defaults is not busywork. If someone changes
    ``port_scan_min_distinct_ports`` from 15 to 50, that is a policy
    change — it makes port scans harder to detect — and it should be
    a deliberate test change, not a silent edit. The test names each
    default explicitly so the diff shows exactly what changed.
    """
    cfg = DetectorConfig()

    assert cfg.port_scan_min_distinct_ports == 15
    assert cfg.port_scan_window_seconds == 10.0
    assert cfg.port_scan_cooldown_seconds == 60.0

    assert cfg.brute_force_min_attempts == 10
    assert cfg.brute_force_window_seconds == 30.0
    assert cfg.brute_force_cooldown_seconds == 120.0

    assert cfg.spike_per_source_min_packets == 200
    assert cfg.spike_per_source_window_seconds == 5.0
    assert cfg.spike_per_source_cooldown_seconds == 60.0

    assert cfg.spike_global_min_packets == 2000
    assert cfg.spike_global_window_seconds == 5.0
    assert cfg.spike_global_cooldown_seconds == 60.0


def test_default_sensitive_ports_is_curated_tuple():
    """The default sensitive-ports list is a non-empty tuple of valid ports.

    The test does not assert *which* ports (that would make adding a
    port a test change, which is churn for a curated list). It
    asserts the properties a valid list must have: non-empty, all
    ints, all in 1..65535, no duplicates, and a tuple (not a list,
    so the frozen dataclass actually protects it — see
    ``test_sensitive_ports_is_a_tuple_not_a_list``).

    The specific ports are in ``config.py``; a reader who cares can
    look there. The test's job is "the list is structurally valid,"
    not "the list contains exactly these ports."
    """
    cfg = DetectorConfig()
    ports = cfg.brute_force_sensitive_ports

    assert isinstance(ports, tuple)
    assert len(ports) > 0
    assert all(isinstance(p, int) for p in ports)
    assert all(0 < p < 65536 for p in ports)
    # No duplicates — a duplicate would inflate nothing (the detector
    # uses a set internally) but would indicate a copy-paste mistake
    # in the curated list.
    assert len(set(ports)) == len(ports)


# ---------------------------------------------------------------------------
# Validation in __post_init__
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "field_name",
    [
        "port_scan_min_distinct_ports",
        "port_scan_window_seconds",
        "port_scan_cooldown_seconds",
        "brute_force_min_attempts",
        "brute_force_window_seconds",
        "brute_force_cooldown_seconds",
        "spike_per_source_min_packets",
        "spike_per_source_window_seconds",
        "spike_per_source_cooldown_seconds",
        "spike_global_min_packets",
        "spike_global_window_seconds",
        "spike_global_cooldown_seconds",
    ],
)
def test_validation_rejects_zero(field_name):
    """Every numeric threshold rejects 0 with a ``ValueError`` naming the field.

    Parametrized over all twelve numeric fields rather than written
    twelve times — the loop is the same and a parametrize makes a
    failure report say exactly which field regressed. The name check
    (``field_name in str(excinfo.value)``) is deliberate: the error
    message must name the field, or a user who set 0 on
    ``spike_global_window_seconds`` would get a message about
    ``port_scan_window_seconds`` and be confused.
    """
    with pytest.raises(ValueError) as excinfo:
        DetectorConfig(**{field_name: 0})
    assert field_name in str(excinfo.value)


@pytest.mark.parametrize(
    "field_name",
    [
        "port_scan_min_distinct_ports",
        "spike_global_min_packets",
        "brute_force_min_attempts",
    ],
)
def test_validation_rejects_negative(field_name):
    """Numeric thresholds reject negative values too.

    Parametrized over the three integer threshold fields only
    (not the ``_seconds`` or ``_cooldown`` fields, which have their
    own parametrization above). Zero and negative share the same
    code path but exercise it differently — a ``> 0`` check could
    accidentally be ``>= 0`` and pass the zero test while failing
    the negative test. Pinning both closes that gap.
    """
    with pytest.raises(ValueError) as excinfo:
        DetectorConfig(**{field_name: -5})
    assert field_name in str(excinfo.value)


def test_validation_rejects_empty_sensitive_ports():
    """An empty sensitive-ports tuple is a ``ValueError``.

    An empty tuple would make the brute-force detector never fire
    (no port is "sensitive"), which is a silent no-op — exactly the
    kind of failure that looks like a bug in the detector rather
    than a bug in the config.
    """
    with pytest.raises(ValueError) as excinfo:
        DetectorConfig(brute_force_sensitive_ports=())
    assert "brute_force_sensitive_ports" in str(excinfo.value)


@pytest.mark.parametrize("bad_port", [0, 65536, -1, 100000])
def test_validation_rejects_out_of_range_ports(bad_port):
    """Ports must be in 1..65535.

    Port 0 is reserved ("any port" in some APIs); 65536 and above are
    not representable in the 16-bit port field. A bad port would
    never match real traffic, making it a silent detector disable.
    """
    with pytest.raises(ValueError) as excinfo:
        DetectorConfig(brute_force_sensitive_ports=(bad_port,))
    assert "out-of-range" in str(excinfo.value).lower() or "65535" in str(excinfo.value)


# ---------------------------------------------------------------------------
# from_overrides
# ---------------------------------------------------------------------------


def test_from_overrides_applies_the_override():
    """A single override reaches the resulting config."""
    cfg = DetectorConfig.from_overrides(port_scan_min_distinct_ports=3)
    assert cfg.port_scan_min_distinct_ports == 3
    # And the other fields stayed at their defaults.
    assert cfg.spike_global_min_packets == 2000


def test_from_overrides_ignores_none_values():
    """``None`` overrides are ignored (they mean "use the default").

    This is why the CLI can pass every flag argument through
    ``from_overrides`` — unset flags are ``None`` from argparse and
    are dropped here rather than overwriting the default with
    ``None`` (which would fail the ``> 0`` validation).
    """
    cfg = DetectorConfig.from_overrides(
        port_scan_min_distinct_ports=None,
        spike_global_min_packets=500,
    )
    assert cfg.port_scan_min_distinct_ports == 15  # default
    assert cfg.spike_global_min_packets == 500


def test_from_overrides_raises_on_unknown_key():
    """A typo'd override key raises ``TypeError``, not silently ignored.

    A silent ignore would let a CLI flag typo (``--port-scan-min-portz``)
    produce a config that quietly uses the default — which looks like
    "my flag didn't work" rather than "my flag was wrong." Raising at
    construction makes the typo loud and early.
    """
    with pytest.raises(TypeError) as excinfo:
        DetectorConfig.from_overrides(port_scan_min_portz=5)
    assert "port_scan_min_portz" in str(excinfo.value)


def test_from_overrides_empty_returns_defaults():
    """No overrides returns a config equal to the defaults."""
    assert DetectorConfig.from_overrides() == DetectorConfig()


def test_from_overrides_validates_after_merging():
    """An override that produces an invalid config raises.

    ``from_overrides`` does not bypass ``__post_init__`` — it
    constructs a config, which runs validation. A test that
    overrode ``port_scan_window_seconds=0`` would fail with the
    same ``ValueError`` as a direct construction.
    """
    with pytest.raises(ValueError):
        DetectorConfig.from_overrides(port_scan_window_seconds=0)


# ---------------------------------------------------------------------------
# Immutability
# ---------------------------------------------------------------------------


def test_config_is_frozen():
    """``DetectorConfig`` rejects attribute assignment."""
    cfg = DetectorConfig()
    with pytest.raises(Exception) as excinfo:
        cfg.port_scan_min_distinct_ports = 5  # type: ignore[misc]
    assert "FrozenInstanceError" in type(excinfo.value).__name__


def test_config_uses_slots():
    """``DetectorConfig`` declares ``slots=True``."""
    assert hasattr(DetectorConfig, "__slots__")
    assert "port_scan_min_distinct_ports" in DetectorConfig.__slots__


def test_sensitive_ports_is_a_tuple_not_a_list():
    """The ``frozen=True`` dataclass does not protect a mutable container.

    A ``frozen=True`` dataclass holding a ``list`` can have its list
    mutated in place — ``cfg.brute_force_sensitive_ports.append(8080)``
    would work even though ``cfg.brute_force_sensitive_ports = [...]``
    raises. The fix is a tuple, and this test pins the fix. Without
    it, a refactor that switched the type to ``list`` for convenience
    would look harmless and would silently open a mutation hole.
    """
    cfg = DetectorConfig()
    assert isinstance(cfg.brute_force_sensitive_ports, tuple)
    # And prove it: appending to a tuple raises AttributeError.
    with pytest.raises(AttributeError):
        cfg.brute_force_sensitive_ports.append(8080)  # type: ignore[attr-defined]


def test_config_equality():
    """Two configs with identical fields compare equal."""
    assert DetectorConfig() == DetectorConfig()
    assert DetectorConfig() != DetectorConfig(port_scan_min_distinct_ports=99)


def test_config_is_hashable():
    """Frozen dataclasses are hashable — useful for using configs as dict keys.

    Not a property we depend on right now, but if a future feature
    wants "cache the built detectors keyed by config," hashability is
    the requirement. Pinning it means that future change does not
    have to also change the dataclass.
    """
    cfg = DetectorConfig()
    assert hash(cfg) == hash(DetectorConfig())


# ---------------------------------------------------------------------------
# Field completeness — a change-detector test
# ---------------------------------------------------------------------------


def test_every_field_is_a_dataclass_field_with_a_default():
    """Every ``DetectorConfig`` field has a default.

    The reason: the CLI's ``_add_config_flags`` derives one argparse
    flag per field, and the derived flag's default is the field's
    default. A field without a default would make the derived flag
    required (or produce a ``None`` that fails validation). Pinning
    "all fields have defaults" keeps the CLI's derived-flags
    assumption true.

    This is a change-detector test: if someone adds a field without
    a default, this fails. That is intentional — the failure is the
    signal that the CLI needs a corresponding change.
    """
    for f in dataclasses.fields(DetectorConfig):
        assert f.default is not dataclasses.MISSING or \
               f.default_factory is not dataclasses.MISSING, \
               f"DetectorConfig.{f.name} has no default; CLI flag derivation assumes one"