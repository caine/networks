import ipaddress
import json
from urllib.request import urlopen
import socket
import os
import pyasn


sources = [
    {
        "name": "cloudflare",
        "asn": [13335],
    },
    {
        "name": "google",
        "url": "https://www.gstatic.com/ipranges/goog.json",
        "json": True,
    },
    {
        "name": "twitter",
        "asn": [54113, 13414, 35995, 63179],
    },
    {
        "name": "facebook",
        "asn": [32934],
    },
    {
        "name": "sites",
        "domains": [
            "rutracker.org",
        ],
    },
]

def get_latest_file(extention: str="") -> str:
    files = [f for f in os.listdir(".") if f.endswith(extention) and os.path.isfile(f)]
    if not files:
        return None
    files.sort(key=lambda f: os.path.getmtime(f), reverse=True)
    return files[0]

def get_db():
    dat_file = get_latest_file(extention="dat")
    if not dat_file:
        archive_file = get_latest_file(extention="bz2")
        if not archive_file:
            os.system("pyasn_util_download.py --latestv4")
            archive_file = get_latest_file(extention="bz2")
        meta_name = archive_file.split(".")[1]
        dat_file = meta_name + ".dat"
        os.system(f"pyasn_util_convert.py --single {archive_file} {dat_file}")
        os.remove(archive_file)
    return pyasn.pyasn(dat_file)

def get_asn(ip):
    asn, cidr = get_db().lookup(ip)
    return {"ip_addr":ip, "asn": asn, "cidr": cidr}

def get_asn_cidr(asn: int):
    cidr = get_db().get_as_prefixes_effective(asn)
    return cidr

def get_url(url: str):
    response = urlopen(url)
    if response.getcode() == 200:
        return response.read().decode('utf-8')
    else:
        raise ValueError(f"wrong response {response.getcode()} for url {url}")

def get_result(url: str, is_json: bool = False):
    text = get_url(url)
    if is_json:
        return(json.loads(text))
    else:
        text_list = text.split("\n")
        text_list = [a for a in text_list if a]
        return({"result": {"ipv4_cidrs": text_list}})

def get_ip_by_domain(domains: list):
    domains_dict = {}
    for domain in domains:
        ip_info_list = []
        ips = socket.gethostbyname_ex(domain)[2]
        for ip in ips:
            ip_info_list.append(get_asn(ip))
        domains_dict[domain] = ip_info_list
    return domains_dict

def get_source(source: dict):
    print(f"processing {source['name']}")
    netlist = []
    if source.get("asn"):
        for asn in source.get("asn"):
            netlist += get_asn_cidr(asn)
    elif source.get("url"):
        result = get_result(source["url"], source["json"])
        if result.get("result"):
            netlist = result["result"].get("ipv4_cidrs")
        elif result.get("prefixes"):
            netlist = [a["ipv4Prefix"] for a in result["prefixes"] if a.get("ipv4Prefix")]
    elif source.get("domains"):
        domain_dict = get_ip_by_domain(source["domains"])
        for domain in domain_dict:
            for ip_info in domain_dict[domain]:
                if ip_info["cidr"]:
                    netlist.append(ip_info["cidr"])
    return sorted([ipaddress.ip_network(net) for net in netlist])

def get_routetext(netlist: list):
    text = ""
    for net in netlist:
        text += f"route add {net.network_address} mask {net.netmask} 0.0.0.0\n"
    return text


cidrlist = []
routefile = ""
for source in sources:
    cidrlist += get_source(source)

cidrlist = ipaddress.collapse_addresses(cidrlist)

with open("routes.bat", "w") as file:
    file.write(get_routetext(cidrlist))
