import lxml.etree as ET
from noctua.models import Host, Service, OSGuess
from uuid import uuid4

def parse_nmap_xml(file_path: str) -> list[Host]:
    hosts = []
    
    # Use iterparse to stream large XML files efficiently
    context = ET.iterparse(file_path, events=('end',), tag='host')
    
    for event, host_elem in context:
        status_elem = host_elem.find('status')
        if status_elem is None or status_elem.get('state') != 'up':
            host_elem.clear()
            continue
            
        address_elem = host_elem.find('address[@addrtype="ipv4"]')
        if address_elem is None:
            host_elem.clear()
            continue
        ip = address_elem.get('addr')
        
        mac_elem = host_elem.find('address[@addrtype="mac"]')
        mac = mac_elem.get('addr') if mac_elem is not None else None
        
        hostnames = []
        hostnames_elem = host_elem.find('hostnames')
        if hostnames_elem is not None:
            for h in hostnames_elem.findall('hostname'):
                hostnames.append(h.get('name'))
                
        services = []
        ports_elem = host_elem.find('ports')
        if ports_elem is not None:
            for port_elem in ports_elem.findall('port'):
                state_elem = port_elem.find('state')
                if state_elem is None:
                    continue
                state = state_elem.get('state')
                if state not in ('open', 'filtered', 'closed'):
                    continue
                    
                port_id = int(port_elem.get('portid'))
                protocol = port_elem.get('protocol')
                
                service_elem = port_elem.find('service')
                if service_elem is not None:
                    name = service_elem.get('name', 'unknown')
                    product = service_elem.get('product')
                    version = service_elem.get('version')
                    extrainfo = service_elem.get('extrainfo')
                else:
                    name = 'unknown'
                    product = None
                    version = None
                    extrainfo = None
                    
                scripts = {}
                for script_elem in port_elem.findall('script'):
                    scripts[script_elem.get('id')] = script_elem.get('output')
                    
                services.append(Service(
                    port=port_id,
                    protocol=protocol,
                    state=state,
                    name=name,
                    product=product,
                    version=version,
                    extrainfo=extrainfo,
                    scripts=scripts
                ))
                
        os_guess = None
        os_elem = host_elem.find('os')
        if os_elem is not None:
            osmatch = os_elem.find('osmatch')
            if osmatch is not None:
                osclass = osmatch.find('osclass')
                family = osclass.get('osfamily') if osclass is not None else "Unknown"
                os_guess = OSGuess(
                    name=osmatch.get('name'),
                    accuracy=int(osmatch.get('accuracy')),
                    family=family
                )
                
        hosts.append(Host(
            id=uuid4(),
            ip=ip,
            mac=mac,
            hostnames=hostnames,
            os_guess=os_guess,
            status='up',
            services=services
        ))
        
        # Free memory
        host_elem.clear()
        while host_elem.getprevious() is not None:
            del host_elem.getparent()[0]
            
    return hosts
