"""With the cloud resolved to Azure, the engine must behave exactly as it did before AWS."""
import json

import azure_baseline


def test_azure_behaviour_is_unchanged(capsys):
    current = azure_baseline.build()
    capsys.readouterr()
    with open(azure_baseline.SNAPSHOT, encoding="utf-8") as f:
        expected = json.load(f)
    assert sorted(current) == sorted(expected)
    for section in expected:
        assert current[section] == expected[section], f"Azure behaviour changed in: {section}"
