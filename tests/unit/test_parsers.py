import pytest
from noctua.ingestion.nmap_xml import parse_nmap_xml
from noctua.ingestion.masscan import parse_masscan_json

def test_nmap_parser_windows():
    hosts = parse_nmap_xml("tests/fixtures/windows_domain.xml")
    assert len(hosts) == 2
    assert hosts[0].ip == "192.168.1.10"
    assert hosts[0].os_guess.name == "Microsoft Windows Server 2019"
    assert len(hosts[0].services) == 3
    assert hosts[1].ip == "192.168.1.11"

def test_nmap_parser_linux():
    hosts = parse_nmap_xml("tests/fixtures/linux_webstack.xml")
    assert len(hosts) == 1
    assert hosts[0].ip == "10.0.0.5"
    assert len(hosts[0].services) == 5

def test_masscan_parser():
    hosts = parse_masscan_json("tests/fixtures/masscan.json")
    assert len(hosts) == 1
    assert hosts[0].ip == "10.0.0.5"
    assert len(hosts[0].services) == 2
