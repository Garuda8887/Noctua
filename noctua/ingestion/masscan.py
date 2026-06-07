import json
from noctua.models import Host, Service
from uuid import uuid4

def parse_masscan_json(file_path: str) -> list[Host]:
    with open(file_path, 'r', encoding='utf-8') as f:
        data = json.load(f)
        
    hosts_dict = {}
    for entry in data:
        ip = entry.get('ip')
        if not ip:
            continue
            
        if ip not in hosts_dict:
            hosts_dict[ip] = Host(
                id=uuid4(),
                ip=ip,
                status='up',
                services=[]
            )
            
        for port_info in entry.get('ports', []):
            services = hosts_dict[ip].services
            services.append(Service(
                port=port_info.get('port'),
                protocol=port_info.get('proto', 'tcp'),
                state=port_info.get('status', 'open'),
                name='unknown'
            ))
            
    return list(hosts_dict.values())
