"""Local petnames: human-readable names that never leave the machine.

Mesh names are globally unique and secure but not memorable.  A petname
book maps local names (``"alice"``) to mesh names (``"m....mesh"``).
Petnames need no global consensus — your "alice" and my "alice" may
differ — and are never gossiped (SPEC.md section 6).

Rebinding an existing petname to a *different* mesh name raises
``ValueError`` unless ``force=True`` is passed explicitly.  This is the
petname hijack guard: a silent swap of who "alice" points at must never
happen by accident.
"""

from __future__ import annotations

__all__ = ["PetnameBook"]


def _normalise(petname: str) -> str:
    if not isinstance(petname, str):
        raise ValueError("petname must be a string")
    normalised = petname.strip().lower()
    if not normalised:
        raise ValueError("petname must not be empty")
    return normalised


class PetnameBook:
    """A local-only mapping from petnames to mesh names."""

    def __init__(self) -> None:
        self._book: dict[str, str] = {}

    def set(self, petname: str, mesh_name: str, force: bool = False) -> None:
        """Bind ``petname`` (lowercase-normalised) to ``mesh_name``.

        Re-setting the same binding is a no-op.  Binding an existing
        petname to a different mesh name raises ``ValueError`` unless
        ``force=True``.
        """
        key = _normalise(petname)
        if not isinstance(mesh_name, str) or not mesh_name.strip():
            raise ValueError("mesh_name must be a non-empty string")
        target = mesh_name.strip()
        existing = self._book.get(key)
        if existing is not None and existing != target and not force:
            raise ValueError(
                f"petname {key!r} is already bound to {existing!r}; "
                "pass force=True to rebind it"
            )
        self._book[key] = target

    def resolve(self, petname: str) -> str | None:
        """Return the mesh name bound to ``petname``, or None."""
        try:
            key = _normalise(petname)
        except ValueError:
            return None
        return self._book.get(key)

    def remove(self, petname: str) -> bool:
        """Remove ``petname``; return True iff it was present."""
        try:
            key = _normalise(petname)
        except ValueError:
            return False
        return self._book.pop(key, None) is not None

    def all(self) -> dict[str, str]:
        """Return a copy of all petname -> mesh name bindings."""
        return dict(self._book)

    def __len__(self) -> int:
        return len(self._book)

    def __contains__(self, petname: str) -> bool:
        return self.resolve(petname) is not None
