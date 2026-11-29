from scripts.check_docs import check_docs


def test_documentation_links_and_pinned_versions_are_valid():
    assert check_docs() == []
