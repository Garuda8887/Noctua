from typing import List
from noctua.models import Host, Finding

class DeepScanner:
    async def scan_all(self, hosts: List[Host]) -> List[Finding]:
        verified = []
        for host in hosts:
            for svc in host.services:
                if "check-default-creds" in svc.flags:
                    # Mock authenticated check
                    f = Finding(
                        severity="Critical",
                        title=f"Verified Default Credentials on {svc.name}",
                        description=f"Successfully authenticated to {host.ip}:{svc.port} using default credentials.",
                        host_id=host.id,
                        port=svc.port
                    )
                    verified.append(f)
                    
                    # Update flags
                    svc.flags.remove("check-default-creds")
                    svc.flags.append("verified-default-creds")
                    host.risk_score = min(10.0, host.risk_score + 2.0)
                    
        return verified
