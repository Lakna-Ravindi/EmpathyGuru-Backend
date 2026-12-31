"""In-memory stand-in for the MongoDB `sessions` collection."""

from types import SimpleNamespace


class InMemorySessionCollection:
    """Supports only the queries SessionStore uses."""

    def __init__(self):
        self.documents = {}
        self.writes = 0

    @staticmethod
    def _matches(document, query):
        return all(
            document.get(key) <= expected["$lte"]
            if isinstance(expected, dict)
            else document.get(key) == expected
            for key, expected in query.items()
        )

    def insert_one(self, document):
        assert document["session_id"] not in self.documents
        self.documents[document["session_id"]] = dict(document)

    def find_one(self, query):
        return next(
            (dict(doc) for doc in self.documents.values() if self._matches(doc, query)), None
        )

    def update_one(self, query, update):
        for document in self.documents.values():
            if self._matches(document, query):
                document.update(update["$set"])
                self.writes += 1
                return SimpleNamespace(matched_count=1)
        return SimpleNamespace(matched_count=0)
