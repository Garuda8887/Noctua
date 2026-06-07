import pytest
import tempfile
from pathlib import Path
from noctua.store.sqlite import NoctuaStore
from noctua.ingestion.nmap_xml import parse_nmap_xml

@pytest.mark.asyncio
async def test_store():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test.sqlite"
        store = NoctuaStore(str(db_path))
        await store.init_db()
        
        hosts = parse_nmap_xml("tests/fixtures/windows_domain.xml")
        for host in hosts:
            await store.save_host(host)
            
        saved_hosts = await store.get_hosts()
        assert len(saved_hosts) == 2
        
        ips = [h.ip for h in saved_hosts]
        assert "192.168.1.10" in ips
        assert "192.168.1.11" in ips
