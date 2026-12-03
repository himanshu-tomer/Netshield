import time

from src.cache import get_cached, save_cache
from src.connections import get_public_connections, get_unique_ips
from src.process_info import get_process_name
from src.report import save_report
from src.virustotal import check_ip, get_verdict

DELAY = 16  # free API: 4 requests/min


def main():
    conns = get_public_connections()
    ips = get_unique_ips(conns)

    # IP -> programs aur ports
    ip_procs, ip_ports = {}, {}
    for c in conns:
        name = get_process_name(c["pid"])
        ip_procs.setdefault(c["remote_ip"], set()).add(name)
        ip_ports.setdefault(c["remote_ip"], set()).add(c["remote_port"])

    print(f"[+] Public connections: {len(conns)}")
    print(f"[+] Unique IPs to check: {len(ips)}\n")

    rows = []
    api_calls = 0

    for ip in ips:
        result = get_cached(ip)
        source = "cache"

        if result is None:
            if api_calls > 0:
                time.sleep(DELAY)
            result = check_ip(ip)
            save_cache(ip, result)
            api_calls += 1
            source = "api"

        verdict = get_verdict(result)
        procs = ", ".join(sorted(ip_procs[ip]))
        ports = ", ".join(sorted(ip_ports[ip]))

        if verdict == "ERROR":
            print(f"{ip:<40} {verdict:<11} {result['error']} | {procs}")
        else:
            print(f"{ip:<40} {verdict:<11} mal={result['malicious']} "
                  f"sus={result['suspicious']} {result['country']:<3} "
                  f"{result['owner'][:20]:<20} [{source}] | {procs}")

        rows.append({**result, "verdict": verdict, "processes": procs,
                     "ports": ports, "source": source})

    # Summary
    bad = [r for r in rows if r["verdict"] in ("MALICIOUS", "SUSPICIOUS")]
    print(f"\n[+] API calls: {api_calls}, cache se: {len(ips) - api_calls}")
    print(f"[+] Malicious/Suspicious IPs: {len(bad)}")

    filename = save_report(rows)
    print(f"[+] Report saved: {filename}")


if __name__ == "__main__":
    main()