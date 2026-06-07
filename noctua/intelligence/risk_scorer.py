from noctua.models import Host

class RiskScorer:
    def score(self, host: Host) -> float:
        score = 0.0
        
        for svc in host.services:
            for cve in svc.cves:
                score += (cve.cvss / 2.0)
                if cve.exploit_available:
                    score += 2.0
                    
            if "smb-signing-disabled" in svc.flags:
                score += 3.0
            if "cleartext-admin" in svc.flags:
                score += 2.0
            if "check-default-creds" in svc.flags:
                score += 1.5
            if "eol-software" in svc.flags:
                score += 1.0
                
        # Cap score at 10.0
        host.risk_score = min(10.0, round(score, 1))
        return host.risk_score
