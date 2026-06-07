import json
from pathlib import Path
from noctua.models import Host, Service, Finding

class DefaultCredsChecker:
    def __init__(self, db_path: str = "data/default_creds.json"):
        self.db_path = Path(db_path)
        self.creds_map = {}
        if self.db_path.exists():
            with open(self.db_path, "r", encoding="utf-8") as f:
                self.creds_map = json.load(f)

    def check(self, host: Host, service: Service) -> list[Finding]:
        findings = []
        if service.name in self.creds_map:
            service.flags.append("check-default-creds")
            creds = self.creds_map[service.name]
            creds_str = ", ".join([f"{c['user']}:{c['password']}" for c in creds])
            findings.append(Finding(
                severity="High",
                title=f"Potential Default Credentials for {service.name}",
                description=f"The service {service.name} might use default credentials: {creds_str}",
                recommendation="Verify and change default credentials.",
                host_id=host.id,
                port=service.port
            ))
        return findings
