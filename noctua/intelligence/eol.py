import json
from pathlib import Path
from noctua.models import Host, Service, Finding

class EOLChecker:
    def __init__(self, db_path: str = "data/eol.json"):
        self.db_path = Path(db_path)
        self.eol_map = {}
        if self.db_path.exists():
            with open(self.db_path, "r", encoding="utf-8") as f:
                self.eol_map = json.load(f)

    def check(self, host: Host, service: Service) -> list[Finding]:
        findings = []
        if not service.product:
            return findings
            
        if service.product in self.eol_map:
            eol_versions = self.eol_map[service.product]
            if "*" in eol_versions or service.version in eol_versions:
                service.flags.append("eol-software")
                findings.append(Finding(
                    severity="Medium",
                    title="End-of-Life Software",
                    description=f"The software {service.product} {service.version or ''} is End-of-Life.",
                    recommendation="Upgrade to a supported version.",
                    host_id=host.id,
                    port=service.port
                ))
        return findings
