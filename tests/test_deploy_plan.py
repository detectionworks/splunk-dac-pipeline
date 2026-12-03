from dac.compile import MANAGED_MARKER
from dac.deploy import apply, format_plan, plan
from tests.fakes import FakeSavedSearches

A = {"search": "index=a sourcetype=a", "disabled": "0", "alert.suppress": "1"}
B = {"search": "index=b sourcetype=b", "disabled": "0", "alert.suppress": "1"}
OLD = {"search": "index=o sourcetype=o", "description": f"Old one.\n{MANAGED_MARKER}. id: x"}


def actions(changes):
    return {(c.action, c.name) for c in changes}


def test_new_search_is_created():
    assert actions(plan({"DaC - A": A}, {})) == {("create", "DaC - A")}


def test_identical_search_is_unchanged():
    assert actions(plan({"DaC - A": A}, {"DaC - A": dict(A)})) == {("unchanged", "DaC - A")}


def test_changed_field_is_an_update_with_only_that_field():
    current = {"DaC - A": {**A, "search": "index=old sourcetype=a"}}
    [change] = plan({"DaC - A": A}, current)
    assert change.action == "update"
    assert change.params == {"search": "index=a sourcetype=a"}
    assert change.diffs == {"search": ("index=old sourcetype=a", "index=a sourcetype=a")}


def test_splunk_booleans_and_numbers_compare_equal_to_strings():
    current = {"DaC - A": {"search": A["search"], "disabled": False, "alert.suppress": True}}
    assert actions(plan({"DaC - A": A}, current)) == {("unchanged", "DaC - A")}


def test_settings_we_do_not_manage_are_ignored():
    current = {"DaC - A": {**A, "action.email.to": "soc@example.com"}}
    assert actions(plan({"DaC - A": A}, current)) == {("unchanged", "DaC - A")}


def test_extra_managed_search_is_kept_without_prune():
    changes = plan({"DaC - A": A}, {"DaC - A": dict(A), "DaC - Old": dict(OLD)})
    assert ("delete", "DaC - Old") not in actions(changes)


def test_extra_managed_search_is_deleted_with_prune():
    changes = plan({"DaC - A": A}, {"DaC - A": dict(A), "DaC - Old": dict(OLD)}, prune=True)
    assert ("delete", "DaC - Old") in actions(changes)


def test_plan_is_sorted_by_name():
    changes = plan({"DaC - B": B, "DaC - A": A}, {})
    assert [c.name for c in changes] == ["DaC - A", "DaC - B"]


def test_apply_brings_splunk_to_the_desired_state():
    api = FakeSavedSearches({"DaC - A": {**A, "search": "old"}, "DaC - Old": OLD})
    desired = {"DaC - A": A, "DaC - B": B}
    apply(plan(desired, api.list("DaC - "), prune=True), api)
    assert api.searches == {"DaC - A": A, "DaC - B": B}


def test_apply_twice_makes_no_further_calls():
    api = FakeSavedSearches()
    desired = {"DaC - A": A}
    apply(plan(desired, api.list("DaC - ")), api)
    api.calls.clear()
    apply(plan(desired, api.list("DaC - ")), api)
    assert api.calls == []


def test_format_plan_shows_changes_and_summary():
    current = {"DaC - A": {**A, "disabled": "1"}, "DaC - Old": OLD}
    text = format_plan(plan({"DaC - A": A, "DaC - B": B}, current, prune=True))
    assert "+ create DaC - B" in text
    assert "~ update DaC - A" in text
    assert "    disabled: '1' -> '0'" in text
    assert "- delete DaC - Old" in text
    assert "1 to create, 1 to update, 1 to delete, 0 unchanged" in text


def test_prune_never_deletes_a_search_without_the_managed_marker():
    hand_made = {"search": "index=h sourcetype=h", "description": "Made in the UI"}
    changes = plan({"DaC - A": A}, {"DaC - A": dict(A), "DaC - Manual": hand_made}, prune=True)
    assert ("delete", "DaC - Manual") not in actions(changes)
