import pytest
from noctua.reporting.report import HTMLReporter
from noctua.models import Host, Service
from noctua.llm.validator import AttackNarrative
from uuid import uuid4

def test_html_reporter():
    reporter = HTMLReporter()
    
    h1 = Host(id=uuid4(), ip="192.168.1.10", status="up", risk_score=8.5)
    h1.services.append(Service(port=445, protocol="tcp", name="microsoft-ds", state="open", flags=["smb-signing-disabled"]))
    
    narrative = AttackNarrative(
        narrative="Test narrative",
        top_vectors=["SMB"],
        recommended_next_steps=["Patch"]
    )
    
    html = reporter.generate([h1], narrative)
    
    assert "Test narrative" in html
    assert "192.168.1.10" in html
    assert "smb-signing-disabled" in html
