import os
from pathlib import Path

def generate_massive_xml(num_hosts=500, output_path="tests/fixtures/massive_scan.xml"):
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)
    
    xml = ['<?xml version="1.0" encoding="UTF-8"?>']
    xml.append('<!DOCTYPE nmaprun>')
    xml.append('<nmaprun scanner="nmap" args="nmap -sS -sV -O -p- 10.0.0.0/16" start="1600000000" startstr="Mon Jan 1 00:00:00 2026" version="7.94" xmloutputversion="1.05">')
    
    for i in range(1, num_hosts + 1):
        ip = f"10.0.{i//256}.{i%256}"
        host_xml = f"""
<host starttime="1600000000" endtime="1600000005">
    <status state="up" reason="user-set" reason_ttl="0"/>
    <address addr="{ip}" addrtype="ipv4"/>
    <hostnames>
        <hostname name="server-{i}.local" type="user"/>
    </hostnames>
    <ports>
        <port protocol="tcp" portid="22">
            <state state="open" reason="syn-ack" reason_ttl="64"/>
            <service name="ssh" product="OpenSSH" version="8.2p1 Ubuntu 4ubuntu0.5" extrainfo="Ubuntu Linux; protocol 2.0" ostype="Linux" method="probed" conf="10"/>
        </port>
        <port protocol="tcp" portid="80">
            <state state="open" reason="syn-ack" reason_ttl="64"/>
            <service name="http" product="nginx" version="1.18.0" method="probed" conf="10"/>
        </port>
        <port protocol="tcp" portid="445">
            <state state="open" reason="syn-ack" reason_ttl="64"/>
            <service name="microsoft-ds" product="Microsoft Windows Server 2008 R2 - 2012 microsoft-ds" ostype="Windows" method="probed" conf="10"/>
        </port>
    </ports>
    <os>
        <osmatch name="Linux 4.15 - 5.6" accuracy="95" line="65105"/>
    </os>
</host>
"""
        xml.append(host_xml)
        
    xml.append('<runstats><finished time="1600000010" timestr="Mon Jan 1 00:00:10 2026" summary="Nmap done at Mon Jan 1 00:00:10 2026; 500 IP addresses (500 hosts up) scanned in 10.00 seconds" elapsed="10.00" exit="success"/><hosts up="500" down="0" total="500"/></runstats>')
    xml.append('</nmaprun>')
    
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(xml))
        
if __name__ == "__main__":
    generate_massive_xml(500)
    print("Massive XML generated.")
