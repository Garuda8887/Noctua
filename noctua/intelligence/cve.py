import json
from pathlib import Path
from noctua.models import Service, CVERef

class CVECorrelator:
    def __init__(self, db_path: str = "data/cve_db.json"):
        self.db_path = Path(db_path)
        self.cve_map = {}
        if self.db_path.exists():
            with open(self.db_path, "r", encoding="utf-8") as f:
                self.cve_map = json.load(f)

    def check_service(self, service: Service):
        if not service.product:
            return
            
        cves_data = []
        key = f"{service.product}:{service.version or ''}"
        if service.extrainfo and key not in self.cve_map:
            key_with_extra = f"{key} {service.extrainfo}"
            if key_with_extra in self.cve_map:
                key = key_with_extra
                
        cves_data.extend(self.cve_map.get(key, []))
        
        prod_lower = service.product.lower()
        if prod_lower in self.cve_map:
            cves_data.extend(self.cve_map.get(prod_lower, []))
            
        for cve_data in cves_data:
            cve_ref = CVERef(**cve_data)
            service.cves.append(cve_ref)
