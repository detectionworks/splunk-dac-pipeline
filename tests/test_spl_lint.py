from dac.spl_lint import lint


def rules(search: str) -> set[str]:
    return {f.rule for f in lint(search)}


GOOD = "index=wineventlog sourcetype=XmlWinEventLog EventCode=4625 | stats count by user, src"


def test_clean_search_has_no_findings():
    assert lint(GOOD) == []


def test_missing_index_is_an_error():
    findings = lint("sourcetype=XmlWinEventLog EventCode=4625 | stats count by user")
    assert [(f.rule, f.level) for f in findings] == [("SPL001", "error")]


def test_wildcard_index_is_an_error():
    assert "SPL002" in rules("index=* sourcetype=XmlWinEventLog | stats count")


def test_quoted_wildcard_index_is_an_error():
    assert "SPL002" in rules('index="*" sourcetype=XmlWinEventLog | stats count')


def test_named_index_with_suffix_wildcard_is_allowed():
    assert rules("index=win* sourcetype=XmlWinEventLog | stats count") == set()


def test_index_in_list_counts_as_index():
    assert rules("index IN (wineventlog, sysmon) sourcetype=XmlWinEventLog | stats count") == set()


def test_missing_sourcetype_is_an_error():
    assert rules("index=wineventlog EventCode=4625 | stats count") == {"SPL003"}


def test_leading_wildcard_value_is_a_warning():
    findings = lint('index=sysmon sourcetype=Sysmon CommandLine="*-enc*" | stats count')
    assert [(f.rule, f.level) for f in findings] == [("SPL004", "warning")]


def test_join_is_a_warning():
    assert "SPL005" in rules(GOOD + " | join user [search index=hr sourcetype=hr:users]")


def test_transaction_is_a_warning():
    assert "SPL005" in rules(GOOD + " | transaction user maxspan=5m")


def test_command_names_inside_quotes_are_ignored():
    search = 'index=web sourcetype=access_combined uri_path="/join" | stats count'
    assert rules(search) == set()


def test_inline_time_range_is_an_error():
    search = "index=wineventlog sourcetype=XmlWinEventLog earliest=-24h | stats count"
    assert "SPL006" in rules(search)


def test_realtime_time_range_is_an_error():
    assert "SPL006" in rules("index=wineventlog sourcetype=XmlWinEventLog latest=rt | stats count")


def test_tstats_on_datamodel_needs_no_index_or_sourcetype():
    search = (
        "| tstats summariesonly=true count from datamodel=Endpoint.Processes "
        "where Processes.process_name=powershell.exe by Processes.dest"
    )
    assert rules(search) == set()


def test_tstats_without_datamodel_needs_index():
    assert "SPL001" in rules("| tstats count where sourcetype=XmlWinEventLog by host")


def test_tstats_with_index_and_no_datamodel_is_allowed():
    search = "| tstats count where index=wineventlog sourcetype=XmlWinEventLog by host"
    assert rules(search) == set()


def test_index_constraint_in_subsearch_does_not_count_for_outer_search():
    search = "sourcetype=XmlWinEventLog [search index=assets sourcetype=cmdb | fields host]"
    assert "SPL001" in rules(search)


def test_index_text_inside_a_quoted_value_does_not_count():
    assert "SPL001" in rules('sourcetype=syslog message="index=main" | stats count')


def test_wildcard_text_inside_a_quoted_value_is_not_flagged():
    assert rules('index=web sourcetype=access_combined query="a=*b" | stats count') == set()
