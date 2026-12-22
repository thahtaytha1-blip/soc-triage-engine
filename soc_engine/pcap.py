"""Turn a packet capture into the CSV text used by the engine."""
import os
import tempfile

from scapy.all import IP, TCP, UDP, Raw, rdpcap

HEADER = "Packet_No,Src_IP,Src_Port,Dst_IP,Dst_Port,Protocol,Flags,Payload_Snippet"


def pcap_to_csv(pcap_bytes):
    """Summarise IPv4 packets, one CSV row each.

    Baseline behaviour: payload text is not escaped, so a payload containing a
    comma adds false columns (threat T2 in docs/THREAT_MODEL.md).
    """
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
        tmp.write(pcap_bytes)
        tmp_path = tmp.name
    try:
        packets = rdpcap(tmp_path)
    finally:
        os.remove(tmp_path)

    rows = [HEADER]
    for number, pkt in enumerate(packets, 1):
        if IP not in pkt:
            continue
        protocol, sport, dport, flags = "OTHER", "-", "-", "-"
        if TCP in pkt:
            protocol = "TCP"
            sport, dport = pkt[TCP].sport, pkt[TCP].dport
            flags = str(pkt[TCP].flags)
        elif UDP in pkt:
            protocol = "UDP"
            sport, dport = pkt[UDP].sport, pkt[UDP].dport
        payload = ""
        if Raw in pkt:
            payload = pkt[Raw].load.decode("utf-8", errors="ignore").strip()
            payload = payload.replace("\r", " ").replace("\n", " ")[:80]
        rows.append(
            f"{number},{pkt[IP].src},{sport},{pkt[IP].dst},{dport},"
            f"{protocol},{flags},{payload}"
        )
    return "\n".join(rows)
