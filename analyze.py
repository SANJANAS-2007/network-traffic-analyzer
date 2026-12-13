import csv
from collections import Counter
from pathlib import Path

csv_path = Path(__file__).parent / "data" / "capture.csv"

rows = []
with csv_path.open(mode="r", encoding="utf-8", errors="replace", newline="") as f:
    reader = csv.reader(f)
    for row in reader:
        # Wireshark summary rows start with a numeric packet number and have at least 7 columns
        if len(row) >= 7 and row[0].strip().isdigit():
            no, time, delta, src, dst, proto, length = row[:7]
            info = row[7] if len(row) > 7 else ""
            try:
                size = int(length.strip())
            except ValueError:
                size = 0
            rows.append({
                "no": int(no.strip()),
                "src": src.strip(),
                "dst": dst.strip(),
                "proto": proto.strip(),
                "size": size,
                "info": info.strip(),
            })

total = len(rows)
print(f"Total packets parsed: {total}")

if total > 0:
    proto_counts = Counter(r["proto"] for r in rows)
    print("\n--- Protocol Distribution ---")
    for proto, count in proto_counts.most_common():
        pct = (count / total) * 100
        print(f"{proto:12} : {count:5} ({pct:.2f}%)")

    src_counts = Counter(r["src"] for r in rows)
    print("\n--- Top 5 Source IPs ---")
    for ip, count in src_counts.most_common(5):
        print(f"{ip:42} : {count}")

    dst_counts = Counter(r["dst"] for r in rows)
    print("\n--- Top 5 Destination IPs ---")
    for ip, count in dst_counts.most_common(5):
        print(f"{ip:42} : {count}")

    avg_size = sum(r["size"] for r in rows) / total
    max_size = max(r["size"] for r in rows)
    print(f"\nAverage packet size: {avg_size:.1f} bytes | Max packet size: {max_size} bytes")