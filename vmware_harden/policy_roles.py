"""What vmware-policy needs to apply roles to this skill (HLD §18 D-21/D-22).

Policy cannot see which tools escape a role or how a missing target resolves; this
module declares them. Imported by the MCP server (roles apply only to a network
MCP server). With a vmware-policy that has no roles module (< 1.24) nothing is
declared.
"""

from __future__ import annotations

import functools
from contextvars import ContextVar

from vmware_policy import skill_name

#: Tools that give their holder more than a role. Host-path tools are added by
#: policy while a file root is set.
ESCAPES = frozenset()

# Only the new local report opts into explicit snapshot-target resolution.
# The flag has no CLI/MCP argument and is restored before this call returns.
_SNAPSHOT_TARGET: ContextVar[bool] = ContextVar("harden_snapshot_target", default=False)


def _snapshot_target_scope(fn):
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        token = _SNAPSHOT_TARGET.set(True)
        try:
            return fn(*args, **kwargs)
        finally:
            _SNAPSHOT_TARGET.reset(token)

    return wrapped


def _target_name(target: str | None) -> str:
    """The target the connection layer would use for ``target`` (or the default)."""
    if _SNAPSHOT_TARGET.get():
        if type(target) is not str or not target:
            raise ValueError("The local report requires an explicit snapshot target.")
        return target
    # Scans borrow vmware-aiops' config (an optional extra); without it no target resolves.
    from vmware_aiops.config import load_config

    config = load_config()
    return (config.get_target(target) if target else config.default_target).name


try:
    from vmware_policy.roles import declare_role_metadata
except ImportError:  # vmware-policy without roles: nothing to declare
    declare_role_metadata = None

if declare_role_metadata is not None:
    declare_role_metadata(
        skill_name(__name__),
        escapes=ESCAPES,
        resolver=_target_name,
    )
