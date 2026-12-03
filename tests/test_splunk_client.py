import pytest

from dac.splunk_client import SplunkError, SplunkSavedSearches
from tests.fake_splunk import TOKEN, FakeSplunk


@pytest.fixture
def splunk():
    with FakeSplunk() as fake:
        yield fake


def client(splunk, token=TOKEN):
    return SplunkSavedSearches(splunk.url, app="search", owner="nobody", token=token)


def test_create_then_list(splunk):
    api = client(splunk)
    api.create("DaC - A", {"search": "index=a sourcetype=a", "disabled": "0"})
    assert api.list("DaC - ") == {"DaC - A": {"search": "index=a sourcetype=a", "disabled": "0"}}


def test_list_filters_by_prefix(splunk):
    splunk.searches["Other"] = {"app": "search", "content": {"search": "x"}}
    splunk.searches["DaC - A"] = {"app": "search", "content": {"search": "a"}}
    assert set(client(splunk).list("DaC - ")) == {"DaC - A"}


def test_list_ignores_searches_from_other_apps(splunk):
    splunk.searches["DaC - A"] = {
        "app": "SplunkEnterpriseSecuritySuite",
        "content": {"search": "a"},
    }
    assert client(splunk).list("DaC - ") == {}


def test_update_names_with_spaces_and_slashes(splunk):
    api = client(splunk)
    api.create("DaC - A/B test", {"search": "old"})
    api.update("DaC - A/B test", {"search": "new"})
    assert splunk.searches["DaC - A/B test"]["content"]["search"] == "new"


def test_delete(splunk):
    api = client(splunk)
    api.create("DaC - A", {"search": "a"})
    api.delete("DaC - A")
    assert splunk.searches == {}


def test_uses_owner_and_app_namespace(splunk):
    client(splunk).list("DaC - ")
    method, path = splunk.requests[-1]
    assert method == "GET"
    assert path.startswith("/servicesNS/nobody/search/saved/searches?")


def test_bad_token_raises_with_splunk_message(splunk):
    with pytest.raises(SplunkError, match="401.*not properly authenticated"):
        client(splunk, token="wrong").list("DaC - ")


def test_update_missing_search_raises(splunk):
    with pytest.raises(SplunkError, match="404"):
        client(splunk).update("DaC - Missing", {"search": "x"})


def test_needs_token_or_username_and_password():
    with pytest.raises(ValueError):
        SplunkSavedSearches("https://splunk:8089")
