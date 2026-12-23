from ctirl.eval.entities import Extractor, list_sha256

NAMES = ["Mimikatz", "Cobalt Strike"]


def test_types_found():
    e = Extractor(NAMES)
    text = (
        "Mimikatz dumped lsass.exe from C:\\Windows\\Temp\\a.dll and called CreateRemoteThread to reach "
        "10.1.2.3 on port 443 over HTTPS; see CVE-2021-44228. Apache Struts 2.3.1 is affected."
    )
    found = e.extract(text)
    for kind in (
        "software_name",
        "file_name",
        "file_path",
        "api_or_function",
        "ipv4",
        "port",
        "protocol_or_service",
        "cve_id",
        "product_version",
    ):
        assert kind in found, kind


def test_taxonomy_ids_and_prose_are_not_entities():
    e = Extractor(NAMES)
    assert e.count("The adversary uses T1059.003 and maps to CWE-79 in a general way.") == 0
    assert e.count("Adversaries may abuse command interpreters to execute commands.") == 0


def test_software_name_needs_whole_word():
    e = Extractor(NAMES)
    assert "software_name" not in e.extract("The Mimikatzlike tool")
    assert e.extract("It uses Cobalt Strike.")["software_name"] == ["Cobalt Strike"]


def test_hash_changes_with_names():
    assert list_sha256(["A" * 5]) != list_sha256(["B" * 5])
    assert list_sha256(["bbbbb", "aaaaa"]) == list_sha256(["aaaaa", "bbbbb"])
