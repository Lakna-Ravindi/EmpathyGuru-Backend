import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parent.parent
for path in (BACKEND_ROOT, BACKEND_ROOT / "tests"):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))


@pytest.fixture(autouse=True)
def session_collection(monkeypatch):
    """Keep login sessions in memory. The real validation code still runs."""
    import session_store
    from session_helpers import InMemorySessionCollection

    collection = InMemorySessionCollection()
    monkeypatch.setattr(session_store, "_session_store", session_store.SessionStore(collection))
    return collection
