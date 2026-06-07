import pytest
from noctua.models import Host, Service
from pydantic import ValidationError

def test_host_validation():
    host = Host(ip="192.168.1.1", status="up")
    assert host.ip == "192.168.1.1"
    
    with pytest.raises(ValidationError):
        Host(ip="192.168.1.1", status="unknown")
        
def test_service_validation():
    svc = Service(port=80, protocol="tcp", state="open", name="http")
    assert svc.port == 80
    
    with pytest.raises(ValidationError):
        Service(port=80, protocol="tcp", state="open") # missing name
