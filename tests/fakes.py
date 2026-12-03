"""In-memory stand-in for the saved-search API, used by deploy tests."""


class FakeSavedSearches:
    def __init__(self, searches=None):
        self.searches = {name: dict(p) for name, p in (searches or {}).items()}
        self.calls = []

    def list(self, prefix):
        return {n: dict(p) for n, p in self.searches.items() if n.startswith(prefix)}

    def create(self, name, params):
        assert name not in self.searches, f"{name} already exists"
        self.calls.append(("create", name))
        self.searches[name] = dict(params)

    def update(self, name, params):
        assert name in self.searches, f"{name} does not exist"
        self.calls.append(("update", name))
        self.searches[name].update(params)

    def delete(self, name):
        assert name in self.searches, f"{name} does not exist"
        self.calls.append(("delete", name))
        del self.searches[name]
