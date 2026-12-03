import os
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VT_API_KEY")
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/"


def check_ip(ip):
    """VirusTotal se ek IP ki reputation laata hai"""
    headers = {"x-apikey": API_KEY}

    try:
        r = requests.get(VT_URL + ip, headers=headers, timeout=15)
    except requests.RequestException as e:
        return {"ip": ip, "error": str(e)}

    if r.status_code != 200:
        return {"ip": ip, "error": f"HTTP {r.status_code}"}

    attr = r.json()["data"]["attributes"]
    stats = attr["last_analysis_stats"]

    return {
        "ip": ip,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "country": attr.get("country", "N/A"),
        "owner": attr.get("as_owner", "N/A"),
    }

def get_verdict(result):
    """VirusTotal result se verdict nikalta hai"""
    if "error" in result:
        return "ERROR"

    total =result["malicious"] + result["suspicious"] + result["harmless"]
    if total == 0:
        return "UNKNOWN"     #VT ke paas is IP ka data hi nahi

    if result["malicious"] >= 3:
        return "MALICIOUS"
    if result["malicious"] >= 1 or result["suspicious"] >= 1:
        return "SUSPICIOUS"
    return "CLEAN"