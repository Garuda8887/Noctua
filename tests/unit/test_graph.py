import pytest
from noctua.models import Host, Service
from noctua.store.graph import NetworkGraphBuilder
from uuid import uuid4

def test_graph_builder():
    builder = NetworkGraphBuilder()
    
    h1 = Host(id=uuid4(), ip="192.168.1.10", status="up")
    h1.services.append(Service(port=445, protocol="tcp", name="microsoft-ds", extrainfo="workgroup: CORP", state="open"))
    
    h2 = Host(id=uuid4(), ip="192.168.1.11", status="up")
    h2.services.append(Service(port=445, protocol="tcp", name="microsoft-ds", extrainfo="workgroup: CORP", state="open"))
    
    builder.build([h1, h2])
    
    # Check shortest path
    path = builder.get_shortest_path("192.168.1.10", "192.168.1.11")
    assert path is not None
    assert path[0] == str(h1.id)
    assert path[-1] == str(h2.id)
