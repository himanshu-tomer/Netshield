import ipaddress
import time

import pandas as pd
import streamlit as st

from src.cache import get_cached, save_cache
from src.connections import get_public_connections, get_unique_ips
from src.process_info import get_process_name
from src.virustotal import check_ip, get_verdict

DELAY = 16  # free API tier allows 4 requests per minute
SEVERITY = {"MALICIOUS": 0, "SUSPICIOUS": 1, "ERROR": 2,
            "UNKNOWN": 3, "NOT CHECKED": 4, "CLEAN": 5}
COLORS = {"MALICIOUS": "#f8d7da", "SUSPICIOUS": "#fff3cd",
          "UNKNOWN": "#e2e3e5", "CLEAN": "#d4edda"}

st.set_page_config(page_title="NetShield | Threat Analyzer", page_icon="🛡️",
                   layout="wide")


def style_verdict(value):
    color = COLORS.get(value, "")
    return f"background-color: {color}; color: #212529" if color else ""


def render_lookup():
    ip = st.text_input("Enter an IP address", placeholder="e.g. 8.8.8.8")

    if not st.button("Analyze", type="primary"):
        return

    ip = ip.strip()

    try:
        ip_obj = ipaddress.ip_address(ip)
    except ValueError:
        st.error("Invalid input. Please enter a valid IPv4 or IPv6 address.")
        return

    if not ip_obj.is_global:
        st.warning("This is a private or reserved address. "
                   "Reputation lookups apply only to public IP addresses.")
        return

    result = get_cached(ip)
    source = "Local cache"
    if result is None:
        with st.spinner("Querying VirusTotal..."):
            result = check_ip(ip)
        save_cache(ip, result)
        source = "VirusTotal API"

    verdict = get_verdict(result)

    if verdict == "ERROR":
        st.error(f"Lookup failed: {result['error']}")
        return

    if verdict == "MALICIOUS":
        st.error("🚨 Verdict: MALICIOUS")
    elif verdict == "SUSPICIOUS":
        st.warning("⚠️ Verdict: SUSPICIOUS")
    elif verdict == "UNKNOWN":
        st.info("❔ Verdict: UNKNOWN. VirusTotal has no analysis data for this IP.")
    else:
        st.success("✅ Verdict: CLEAN")

    st.subheader(ip)

    c1, c2, c3 = st.columns(3)
    c1.metric("Malicious", result["malicious"])
    c2.metric("Suspicious", result["suspicious"])
    c3.metric("Harmless", result["harmless"])

    st.write(f"**Country:** {result['country']}")
    st.write(f"**Network owner:** {result['owner']}")
    st.caption(f"Data source: {source}")


def run_scan(max_api):
    """Scan live connections and return a DataFrame of results."""
    conns = get_public_connections()
    if not conns:
        return None

    ips = get_unique_ips(conns)

    ip_procs, ip_ports = {}, {}
    for c in conns:
        name = get_process_name(c["pid"])
        ip_procs.setdefault(c["remote_ip"], set()).add(name)
        ip_ports.setdefault(c["remote_ip"], set()).add(c["remote_port"])

    rows = []
    api_calls = 0
    progress = st.progress(0.0, text="Starting scan...")

    for i, ip in enumerate(ips):
        progress.progress(i / len(ips), text=f"Analyzing {ip} ({i + 1}/{len(ips)})")

        result = get_cached(ip)
        source = "cache"

        if result is None:
            if api_calls >= max_api:
                result, source = {}, "skipped"
            else:
                if api_calls > 0:
                    time.sleep(DELAY)  # respect the API rate limit
                result = check_ip(ip)
                save_cache(ip, result)
                api_calls += 1
                source = "api"

        verdict = get_verdict(result) if result else "NOT CHECKED"

        rows.append({
            "ip": ip,
            "verdict": verdict,
            "malicious": result.get("malicious", ""),
            "suspicious": result.get("suspicious", ""),
            "harmless": result.get("harmless", ""),
            "country": result.get("country", ""),
            "owner": result.get("owner", result.get("error", "")),
            "processes": ", ".join(sorted(ip_procs[ip])),
            "ports": ", ".join(sorted(ip_ports[ip])),
            "source": source,
        })

    progress.empty()

    df = pd.DataFrame(rows)
    df["_rank"] = df["verdict"].map(SEVERITY)
    return df.sort_values("_rank").drop(columns="_rank").reset_index(drop=True)


def render_scan():
    st.write("Analyze the live network connections of this machine. "
             "Remote public IPs are mapped to their processes and checked "
             "against VirusTotal.")

    max_api = st.number_input(
        "Maximum new VirusTotal lookups per scan", min_value=1, max_value=30,
        value=8, help="The free API tier allows 4 requests per minute. "
                      "Cached IPs do not count.")

    if st.button("Run scan", type="primary"):
        df = run_scan(int(max_api))
        if df is None:
            st.info("No active connections to public IP addresses were found.")
            st.session_state.pop("scan_df", None)
        else:
            st.session_state["scan_df"] = df

    df = st.session_state.get("scan_df")
    if df is None:
        return

    counts = df["verdict"].value_counts()
    cols = st.columns(5)
    for col, label in zip(cols, ["MALICIOUS", "SUSPICIOUS", "UNKNOWN",
                                  "CLEAN", "NOT CHECKED"]):
        col.metric(label.title(), int(counts.get(label, 0)))

    if counts.get("MALICIOUS", 0) or counts.get("SUSPICIOUS", 0):
        st.error("Flagged IPs detected. Review the highlighted rows below.")
    else:
        st.success("No malicious or suspicious IPs detected.")

    st.dataframe(df.style.map(style_verdict, subset=["verdict"]),
                 hide_index=True)

    st.download_button("Download CSV report", df.to_csv(index=False),
                       file_name="netshield_report.csv", mime="text/csv")


st.title("🛡️ NetShield")
st.caption("Network connection threat analysis powered by the VirusTotal API")

tab_lookup, tab_scan = st.tabs(["IP Lookup", "Scan My System"])

with tab_lookup:
    render_lookup()

with tab_scan:
    render_scan()