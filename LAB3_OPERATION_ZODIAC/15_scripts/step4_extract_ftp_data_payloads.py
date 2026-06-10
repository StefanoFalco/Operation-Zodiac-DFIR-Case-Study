import csv
import re
from pathlib import Path

case_root = Path("/mnt/host_work/LAB3_OPERATION_ZODIAC")
out = case_root / "05_network_forensics"

raw = out / "32_ftp_data_frames_raw.tsv"
decoded = out / "33_ftp_data_payloads_decoded.txt"
ctf = out / "34_ftp_data_ctf_candidates.txt"

payload_dir = out / "ftp_data_payload_bins"
payload_dir.mkdir(exist_ok=True)

all_text = []

with raw.open("r", encoding="utf-8", errors="replace", newline="") as f:
    reader = csv.DictReader(f, delimiter="|", quotechar='"')
    for row in reader:
        frame = row.get("frame.number", "")
        stream = row.get("tcp.stream", "")
        src = row.get("ip.src", "")
        sport = row.get("tcp.srcport", "")
        dst = row.get("ip.dst", "")
        dport = row.get("tcp.dstport", "")
        info = row.get("_ws.col.Info", "")

        hex_payload = row.get("tcp.payload", "") or row.get("data.data", "")
        hex_payload = hex_payload.replace(":", "").replace(",", "").strip()

        if not hex_payload:
            continue

        try:
            data = bytes.fromhex(hex_payload)
        except ValueError:
            continue

        bin_name = payload_dir / f"frame_{frame}_stream_{stream}_{src}_{sport}_to_{dst}_{dport}.bin"
        bin_name.write_bytes(data)

        text = data.decode("utf-8", errors="replace")
        all_text.append((frame, stream, src, sport, dst, dport, info, text, bin_name))

with decoded.open("w", encoding="utf-8") as f:
    f.write("STEP 4 - Decoded FTP-DATA Payloads\n")
    f.write("==================================\n\n")

    for frame, stream, src, sport, dst, dport, info, text, bin_name in all_text:
        f.write("------------------------------------------------------------\n")
        f.write(f"Frame: {frame}\n")
        f.write(f"TCP stream: {stream}\n")
        f.write(f"Direction: {src}:{sport} -> {dst}:{dport}\n")
        f.write(f"Info: {info}\n")
        f.write(f"Saved as: {bin_name}\n")
        f.write("Decoded payload:\n")
        f.write(text)
        if not text.endswith("\n"):
            f.write("\n")
        f.write("\n")

candidates = []
for frame, stream, src, sport, dst, dport, info, text, bin_name in all_text:
    for m in re.findall(r"CTF\{[^}]+\}", text):
        candidates.append((frame, stream, src, sport, dst, dport, m, bin_name))

with ctf.open("w", encoding="utf-8") as f:
    if not candidates:
        f.write("No CTF{...} candidates found in FTP-DATA payloads.\n")
    else:
        for frame, stream, src, sport, dst, dport, flag, bin_name in candidates:
            f.write(
                f"frame={frame} stream={stream} "
                f"direction={src}:{sport}->{dst}:{dport} "
                f"candidate={flag} saved_payload={bin_name}\n"
            )

print(decoded.read_text(encoding="utf-8"))
print("========== CTF candidates ==========")
print(ctf.read_text(encoding="utf-8"))
