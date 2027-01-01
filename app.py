import os

import streamlit as st

from soc_engine import engine, gemini
from soc_engine.pcap import pcap_to_csv

st.set_page_config(page_title="SOC Triage & Threat Hunting Engine", page_icon="🛡️", layout="wide")


@st.cache_data
def parse_pcap_bytes(pcap_bytes):
    """Cached so the same capture is not parsed again on every click."""
    return pcap_to_csv(pcap_bytes)


@st.cache_data(show_spinner=False)
def load_default_logs():
    texts = []
    for name in ("auth.log", "sysmon.json", "network_flows.csv"):
        path = os.path.join("sample_logs", name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                texts.append(f.read())
        else:
            texts.append("")
    return tuple(texts)


st.title("🛡️ Multi-Source SOC Triage & Threat Hunting Engine")
st.caption("Automated Cross-Log Correlation (Linux Auth + Sysmon + Scapy PCAP Parser), MITRE ATT&CK Mapping & Sigma Generation")

with st.sidebar:
    st.header("⚙️ Engine Configuration")
    api_key = st.text_input(
        "Gemini API Key",
        type="password",
        value=os.environ.get("GEMINI_API_KEY", "")
    )
    model_name = st.selectbox(
        "Model",
        gemini.MODELS,
        help="gemini-4-neon needs an API project with billing enabled.",
    )
    protected = st.radio(
        "Version",
        ["Protected", "Baseline (unsafe, for comparison)"],
        help="The baseline is the original version, kept to show the difference.",
    ) == "Protected"
    fast_mode = st.checkbox("⚡ Instant Mode (Lowest Thinking Level)", value=True)

    st.markdown("---")
    st.header("📤 Upload Custom Logs (Optional)")
    st.caption("Use synthetic logs only. Google may use free-tier content to improve its products.")
    uploaded_auth = st.file_uploader("Upload auth.log", type=["log", "txt"])
    uploaded_sysmon = st.file_uploader("Upload sysmon.json", type=["json", "txt"])
    uploaded_pcap = st.file_uploader("Upload Network Capture (.pcap)", type=["pcap", "pcapng", "csv"])
    uploaded_wazuh = st.file_uploader("Upload Wazuh alerts (alerts.json)", type=["json", "jsonl", "txt"])

auth_data, sysmon_data, net_data = load_default_logs()
wazuh_data = ""
if uploaded_wazuh:
    # Do not mix the sample attack into real alerts.
    auth_data = sysmon_data = net_data = ""
    wazuh_data = uploaded_wazuh.getvalue().decode("utf-8", errors="ignore")

if uploaded_auth:
    auth_data = uploaded_auth.getvalue().decode("utf-8", errors="ignore")
if uploaded_sysmon:
    sysmon_data = uploaded_sysmon.getvalue().decode("utf-8", errors="ignore")
if uploaded_pcap:
    if uploaded_pcap.name.lower().endswith((".pcap", ".pcapng")):
        net_data = parse_pcap_bytes(uploaded_pcap.getvalue())
        st.sidebar.success(f"Parsed {uploaded_pcap.name} via Scapy (Cached)!")
    else:
        net_data = uploaded_pcap.getvalue().decode("utf-8", errors="ignore")

with st.expander("📂 View Raw Multi-Source Telemetry Logs", expanded=True):
    col1, col2, col3 = st.columns(3)
    with col1:
        st.subheader("Linux auth.log")
        auth_input = st.text_area("auth.log", auth_data, height=200)
    with col2:
        st.subheader("Sysmon Telemetry")
        sysmon_input = st.text_area("sysmon.json", sysmon_data, height=200)
    with col3:
        st.subheader("Parsed PCAP Flows")
        net_input = st.text_area("network_flows", net_data, height=200)

try:
    job = engine.prepare(
        auth_input, sysmon_input, net_input,
        version=engine.PROTECTED if protected else engine.BASELINE,
        wazuh_text=wazuh_data,
    )
except engine.InputTooLarge as e:
    st.error(str(e))
    st.stop()

with st.expander(f"🔖 Log records with IDs ({len(job.records)})"):
    st.dataframe(
        [
            {"ID": r.record_id, "Malformed": r.malformed, "Original log": r.raw}
            for r in job.records
        ],
        hide_index=True,
    )

if st.button("🚀 Run Automated Threat Hunt & Triage", type="primary"):
    if not api_key:
        st.error("Please enter your Gemini API Key in the sidebar!")
    else:
        try:
            client = gemini.make_client(api_key)
            st.info(f"⚡ Waiting for {model_name} (about {(len(job.prompt) + len(job.system or '')) // 4} tokens sent)...")

            reply = ""
            if protected:
                # The answer is checked as a whole, so nothing unchecked is shown early.
                with st.spinner("Analysing, then checking the answer against the logs..."):
                    reply = "".join(engine.run(job, client, model_name, fast_mode))
            else:
                live = st.empty()
                for text in engine.run(job, client, model_name, fast_mode):
                    reply += text
                    live.markdown(reply + "▌")
                live.empty()

            if reply:
                st.session_state["last_report"] = engine.complete(job, reply).report
                st.success("Triage Complete!")
            else:
                st.error("The model returned an empty reply. Please try again.")

        except Exception as e:
            st.error(f"API Notice: {e} (Wait a minute if you hit the Free Tier rate limit!)")
            if protected:
                st.session_state["last_report"] = engine.rules_only(job).report
                st.warning("Gemini is not available. The report below uses the detection rules only.")

# Keep the last report available when other controls are clicked.
if "last_report" in st.session_state:
    st.markdown(st.session_state["last_report"])
    st.download_button(
        "📥 Download Incident Report (.md)",
        st.session_state["last_report"],
        "INCIDENT_REPORT.md",
        "text/markdown"
    )
