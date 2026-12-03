import subprocess
import ipaddress


def run_netstat():
    """netstat -ano chalakar raw output return karta hai"""
    return subprocess.check_output(["netstat", "-ano"], text=True)

def parse_connections(raw_output):
    """Raw netstat text ko list of dict me badalta hai"""
    connections = []

    for line in raw_output.splitlines():
        parts = line.split()

        # Sirf TCP/UDP wali lines chahiye
        if not parts or parts[0] not in ("TCP", "UDP"):
            continue

        proto = parts[0]

        if proto == "TCP" and len(parts) >= 5:
            local, remote, state, pid = parts[1], parts[2], parts[3], parts[4]
        elif proto == "UDP" and len(parts) >= 4:
            local, remote, state, pid = parts[1], parts[2], "N/A", parts[3]
        else:
            continue

        # "142.250.77.14:443" -> ip aur port alag
        remote_ip, remote_port = remote.rsplit(":", 1)
        remote_ip = remote_ip.strip("[]")

        connections.append({
            "protocol": proto,
            "local": local,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "state": state,
            "pid": int(pid),
        })

    return connections


def is_public_ip(ip):
    """Public IP ho to True. Private, loopback, 0.0.0.0 ho to False"""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def get_public_connections():
    """Netstat chalao, parse karo, sirf public IP wale connections do"""
    conns = parse_connections(run_netstat())
    return [c for c in conns if is_public_ip(c["remote_ip"])]


def get_unique_ips(conns):
    """Duplicate hatake unique IPs (VirusTotal ko ek IP ek hi baar bhejna hai)"""
    return sorted({c["remote_ip"] for c in conns})