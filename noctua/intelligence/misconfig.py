from noctua.models import Host, Service, Finding

class MisconfigChecker:
    def check(self, host: Host, service: Service) -> list[Finding]:
        findings = []
        
        # 1. SMB signing disabled
        if service.port == 445 or service.name == "microsoft-ds":
            smb_script = service.scripts.get("smb-security-mode", "")
            if "message_signing: disabled" in smb_script:
                service.flags.append("smb-signing-disabled")
                findings.append(Finding(
                    severity="High",
                    title="SMB Signing Disabled",
                    description=f"Host {host.ip} has SMB signing disabled, making it vulnerable to NTLM relay attacks.",
                    recommendation="Enable SMB signing via GPO.",
                    host_id=host.id,
                    port=service.port
                ))
                
        # 2. Anonymous FTP
        if service.port == 21 or service.name == "ftp":
            ftp_anon = service.scripts.get("ftp-anon", "")
            if "Anonymous FTP login allowed" in ftp_anon:
                service.flags.append("ftp-anonymous-login")
                findings.append(Finding(
                    severity="Medium",
                    title="Anonymous FTP Allowed",
                    description="The FTP service allows anonymous logins.",
                    host_id=host.id,
                    port=service.port
                ))
                
        # 3. Telnet open
        if service.port == 23 or service.name == "telnet":
            service.flags.append("cleartext-admin")
            findings.append(Finding(
                severity="High",
                title="Telnet Service Open",
                description="Cleartext remote administration protocol in use.",
                host_id=host.id,
                port=service.port
            ))
            
        return findings
