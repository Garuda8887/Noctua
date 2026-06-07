from noctua.models import Host, Finding
from noctua.intelligence.cve import CVECorrelator
from noctua.intelligence.misconfig import MisconfigChecker
from noctua.intelligence.defaultcreds import DefaultCredsChecker
from noctua.intelligence.eol import EOLChecker
from noctua.intelligence.risk_scorer import RiskScorer

class IntelligencePipeline:
    def __init__(self, data_dir="data"):
        self.cve_correlator = CVECorrelator(f"{data_dir}/cve_db.json")
        self.misconfig_checker = MisconfigChecker()
        self.creds_checker = DefaultCredsChecker(f"{data_dir}/default_creds.json")
        self.eol_checker = EOLChecker(f"{data_dir}/eol.json")
        self.risk_scorer = RiskScorer()

    def run(self, host: Host) -> list[Finding]:
        all_findings = []
        for svc in host.services:
            self.cve_correlator.check_service(svc)
            
            all_findings.extend(self.misconfig_checker.check(host, svc))
            all_findings.extend(self.creds_checker.check(host, svc))
            all_findings.extend(self.eol_checker.check(host, svc))
            
        self.risk_scorer.score(host)
        return all_findings
