import pytest
from noctua.models import Host, Service
from noctua.intelligence.pipeline import IntelligencePipeline
from uuid import uuid4

def test_intelligence_pipeline():
    pipeline = IntelligencePipeline(data_dir="data")
    
    host = Host(ip="10.0.0.5", status="up")
    
    # Add a mock service that matches our mock data
    svc_nginx = Service(port=80, protocol="tcp", state="open", name="http", product="nginx", version="1.18.0")
    host.services.append(svc_nginx)
    
    # Add a mock service for misconfig
    svc_smb = Service(port=445, protocol="tcp", state="open", name="microsoft-ds", scripts={"smb-security-mode": "message_signing: disabled"})
    host.services.append(svc_smb)
    
    # Add a mock service for default creds
    svc_tomcat = Service(port=8080, protocol="tcp", state="open", name="tomcat")
    host.services.append(svc_tomcat)

    findings = pipeline.run(host)
    
    assert len(findings) > 0
    
    # Check CVEs
    assert len(svc_nginx.cves) == 1
    assert svc_nginx.cves[0].cve_id == "CVE-2021-23017"
    
    # Check flags
    assert "eol-software" in svc_nginx.flags
    assert "smb-signing-disabled" in svc_smb.flags
    assert "check-default-creds" in svc_tomcat.flags
    
    # Check risk score
    assert host.risk_score > 0.0
