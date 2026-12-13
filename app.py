import csv
from collections import Counter
from pathlib import Path
import streamlit as st

st.set_page_config(page_title="Network Traffic Analyzer", layout="wide")
st.title("Network Traffic Analyzer")
st.caption("Capture, Analyze & Understand — Real Wireshark CSV Telemetry")

csv_path = Path(__file__).parent / "data" / "capture.csv"

rows = []
if csv_path.exists():
    with csv_path.open(mode="r", encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.reader(f):
            if len(row) >= 7 and row[0].strip().isdigit():
                no, time, delta, src, dst, proto, length = row[:7]
                info = row[7] if len(row) > 7 else ""
                try:
                    size = int(length.strip())
                except ValueError:
                    size = 0
                rows.append({
                    "No": int(no.strip()),
                    "Time": time.strip(),
                    "Source IP": src.strip(),
                    "Destination IP": dst.strip(),
                    "Protocol": proto.strip(),
                    "Packet Size": size,
                    "Info": info.strip(),
                })

if not rows:
    st.warning("No packet rows found in data/capture.csv. Export a summary CSV from Wireshark first.")
    st.stop()

proto_counts = Counter(r["Protocol"] for r in rows)
src_counts = Counter(r["Source IP"] for r in rows)
dst_counts = Counter(r["Destination IP"] for r in rows)
unique_ips = set(src_counts.keys()) | set(dst_counts.keys())

c1, c2, c3, c4 = st.columns(4)
c1.metric("Total Packets", f"{len(rows):,}")
c2.metric("Protocols Detected", len(proto_counts))
c3.metric("Unique Source IPs", len(src_counts))
c4.metric("Unique Destination IPs", len(dst_counts))

st.divider()

left, right = st.columns(2)
with left:
    st.subheader("Protocol Distribution")
    proto_table = [
        {"Protocol": p, "Packets": cnt, "Share (%)": round((cnt / len(rows)) * 100, 2)}
        for p, cnt in proto_counts.most_common()
    ]
    st.bar_chart({item["Protocol"]: item["Packets"] for item in proto_table})
    st.dataframe(proto_table, width="stretch", hide_index=True)

with right:
    st.subheader("Top Source & Destination IPs")
    st.write("**Top Source IPs**")
    st.dataframe(
        [{"Source IP": ip, "Packets": cnt} for ip, cnt in src_counts.most_common(5)],
        width="stretch",
        hide_index=True,
    )
    st.write("**Top Destination IPs**")
    st.dataframe(
        [{"Destination IP": ip, "Packets": cnt} for ip, cnt in dst_counts.most_common(5)],
        width="stretch",
        hide_index=True,
    )

st.divider()

st.subheader("Inspect Captured Packets")
protocols_available = ["All"] + [p for p, _ in proto_counts.most_common()]
selected_proto = st.selectbox("Filter by Protocol", protocols_available)
ip_filter = st.text_input("Filter by Source or Destination IP (contains)").strip()

filtered = [
    r for r in rows
    if (selected_proto == "All" or r["Protocol"] == selected_proto)
    and (not ip_filter or ip_filter in r["Source IP"] or ip_filter in r["Destination IP"])
]

st.caption(f"Showing {len(filtered):,} of {len(rows):,} packets (Unique IPs in capture: {len(unique_ips)})")
st.dataframe(filtered[-100:], width="stretch", hide_index=True)