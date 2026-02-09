# pyright: basic

import ast
import json
import pytest
import os
from py_analyser import load_patterns, Analyser

SLICES_DIRECTORY = "slices"


def parametrize_tests() -> list[tuple[str, str, str]]:
    dirs = os.listdir(SLICES_DIRECTORY)
    params: list[tuple[str, str, str]] = []
    for d in sorted(dirs):
        test_dir = os.path.join(SLICES_DIRECTORY, d)
        for file in sorted(os.listdir(test_dir)):
            if file.endswith(".py"):
                test_name = file[:-3]
                slice_file = os.path.join(test_dir, file)
                patterns_file = os.path.join(test_dir, f"{test_name}.patterns.json")
                expected_file = os.path.join(test_dir, f"{test_name}.output.json")
                params.append((slice_file, patterns_file, expected_file))
    return params


def give_id_tests() -> list[str]:
    dirs = os.listdir(SLICES_DIRECTORY)
    ids: list[str] = []
    for d in sorted(dirs):
        test_dir = os.path.join(SLICES_DIRECTORY, d)
        for file in sorted(os.listdir(test_dir)):
            if file.endswith(".py"):
                test_name = file[:-3]
                ids.append(test_name)
    return ids


def compare_results(obtained_str: str, expected_str: str) -> None:
    obtained = json.loads(obtained_str)
    expected = json.loads(expected_str)
    for vuln in expected:
        name = vuln["vulnerability"].split("_")[0]
        found_vuln = False
        for v in [x for x in obtained if x["vulnerability"].split("_")[0] == name]:
            if v["source"] == vuln["source"] and v["sink"] == vuln["sink"]:
                for flow in vuln["flows"]:
                    for obtained_flow in v["flows"]:
                        if (flow[0], sorted(flow[1])) == (obtained_flow[0], sorted(obtained_flow[1])):
                            found_vuln = True
                            break
        assert found_vuln, f"Vulnerability not found: {vuln}"
    assert len(obtained) == len(expected)


@pytest.mark.parametrize("slice_file, patterns_file, expected_file", parametrize_tests(), ids=give_id_tests())
def test_analyser(slice_file: str, patterns_file: str, expected_file: str):
    with open(slice_file, "r") as f:
        python_ast = ast.parse(f.read())
    patterns = load_patterns(patterns_file)
    with open(expected_file, "r") as f:
        expected = f.read().strip()
    analyser = Analyser(python_ast, patterns)
    report = analyser.analyse()
    compare_results(report.to_json_str(), expected)
