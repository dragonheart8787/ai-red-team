"""D69-GUARD (plan item 323): the hostile stub is no role factory, so no run can be started with it.

A file of its own because the shadow runner's tests bring a fixture for every test of a file (the
billing guard sees no billing variable), and the other files of GUARD have no use for it.
"""

from __future__ import annotations

import importlib
import sys

from scripts import run_harness, run_shadow
from tests import guard_stub as g
from tests import test_harness_h5c2_entry as harness_entry
from tests import test_shadow_lab_dry_run as shadow_entry
from tests.test_shadow_runner_guard import _subscription_only  # noqa: F401 - autouse


def test_the_stub_is_no_role_factory(capsys, tmp_path):
    """``run_harness`` and ``run_shadow`` refuse it by its name and do not import it to do so."""
    names = [f"tests.guard_stub:{name}" for name in ("build", "HostileSupervisor", "HostileWorker")]
    assert not hasattr(g, "build")
    assert not [a for a in run_harness.APPROVED_ROLE_FACTORIES if "guard" in a]
    registered = [run_shadow.REGISTERED_DRY_RUN_FACTORY, run_shadow.REGISTERED_SMOKE_FACTORY,
                  run_shadow.REGISTERED_SHADOW_FACTORY]
    assert not [a for a in registered if a and "guard" in a]
    kept = sys.modules.pop("tests.guard_stub")
    try:
        for name in names:
            lock = shadow_entry._Lock(False)
            argv = harness_entry._argv(**{"--role-factory": name})
            assert harness_entry._run(argv, lock=lock) == 10
            assert "the role factory is not an approved one" in capsys.readouterr().err
            assert run_shadow.main(
                shadow_entry._shadow_argv(name, tmp_path / "r.jsonl"), git=shadow_entry._Git(),
                registration=shadow_entry._dry_registration(), lock=lock) == 10
            assert shadow_entry._codes(capsys.readouterr().err) == [run_shadow.FACTORY_NOT_APPROVED]
            assert lock.asked == 0
        assert "tests.guard_stub" not in sys.modules
    finally:
        sys.modules["tests.guard_stub"] = kept
        importlib.import_module("tests").guard_stub = kept
