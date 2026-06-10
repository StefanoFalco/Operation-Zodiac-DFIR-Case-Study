from pathlib import Path
import re

case_root = Path("/mnt/host_work/LAB3_OPERATION_ZODIAC")
re_dir = case_root / "08_malware_static_analysis" / "re_static"

dis_file = re_dir / "02_full_disassembly_intel.txt"
strings_file = re_dir / "07_strings_interesting.txt"
out_file = re_dir / "11_string_xrefs_context.txt"

dis_lines = dis_file.read_text(errors="replace").splitlines()
string_lines = strings_file.read_text(errors="replace").splitlines()

interesting = []

for line in string_lines:
    m = re.match(r"\s*([0-9a-fA-F]+)\s+(.*)", line)
    if not m:
        continue
    addr = m.group(1).lower()
    text = m.group(2)
    interesting.append((addr, text))

with out_file.open("w", encoding="utf-8") as out:
    out.write("STEP 9 - String Xrefs Context\n")
    out.write("=============================\n\n")

    for addr, text in interesting:
        out.write("============================================================\n")
        out.write(f"String offset/address: 0x{addr}\n")
        out.write(f"String text: {text}\n")
        out.write("============================================================\n")

        hits = []
        patterns = [
            f"# {addr}",
            f"# 0x{addr}",
            f"{addr} <",
            f"0x{addr}",
        ]

        for i, line in enumerate(dis_lines):
            lower = line.lower()
            if any(p.lower() in lower for p in patterns):
                hits.append(i)

        if not hits:
            out.write("No direct xref found in objdump comments.\n\n")
            continue

        for i in hits:
            out.write(f"---- XREF around disassembly line {i+1} ----\n")
            start = max(0, i - 12)
            end = min(len(dis_lines), i + 14)

            for j in range(start, end):
                prefix = ">>> " if j == i else "    "
                out.write(f"{prefix}{j+1:06d}: {dis_lines[j]}\n")
            out.write("\n")

print(out_file.read_text(encoding="utf-8"))
