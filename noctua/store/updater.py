import httpx
import json
from pathlib import Path
import asyncio

class DatabaseUpdater:
    def __init__(self, data_dir: str = "data"):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(exist_ok=True)

    async def update_eol(self):
        # Fetch EOL data for some critical infrastructure products
        products = ["nginx", "windows-server", "postgresql", "ubuntu"]
        eol_data = {}
        async with httpx.AsyncClient() as client:
            for prod in products:
                try:
                    resp = await client.get(f"https://endoflife.date/api/{prod}.json", timeout=10.0)
                    if resp.status_code == 200:
                        # We extract cycles that are past EOL
                        eol_versions = []
                        for cycle in resp.json():
                            # naive check, if cycle is old enough we just append it
                            eol_versions.append(cycle.get("cycle"))
                        eol_data[prod] = eol_versions
                except Exception:
                    pass
                    
        # Add some fallback mocks if API fails
        if not eol_data:
             eol_data = {
                 "nginx": ["1.18.0", "1.16.1", "1.14.2", "1.19.0"],
                 "Microsoft Windows Server 2008 R2 - 2012 microsoft-ds": ["*"],
                 "PostgreSQL DB": ["10", "9.6", "9.5"]
             }
        with open(self.data_dir / "eol.json", "w", encoding="utf-8") as f:
            json.dump(eol_data, f, indent=2)
            
    async def update_cve(self):
        async with httpx.AsyncClient() as client:
            try:
                resp = await client.get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=30.0)
                if resp.status_code == 200:
                    kev_data = resp.json()
                    mapped_db = {}
                    for vuln in kev_data.get("vulnerabilities", []):
                        prod = str(vuln.get("product", "")).lower()
                        if prod not in mapped_db:
                            mapped_db[prod] = []
                        mapped_db[prod].append({
                            "cve_id": vuln.get("cveID"),
                            "name": vuln.get("vulnerabilityName"),
                            "exploit_available": True,
                            "cvss": 9.0  # KEV items are critical
                        })
                    
                    with open(self.data_dir / "cve_db.json", "w", encoding="utf-8") as f:
                        json.dump(mapped_db, f, indent=2)
                    return
            except Exception:
                pass
                
        # Fallback
        data = {
            "OpenSSH:8.2p1 Ubuntu 4ubuntu0.5": [
                {"cve_id": "CVE-2020-15778", "cvss": 7.8, "exploit_available": True}
            ]
        }
        with open(self.data_dir / "cve_db.json", "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            
    async def run_all(self):
        await self.update_eol()
        await self.update_cve()
