from pathlib import Path
import re

case_root = Path("/mnt/host_work/LAB3_OPERATION_ZODIAC")
re_dir = case_root / "08_malware_static_analysis" / "re_static"

dis_file = re_dir / "02_full_disassembly_intel.txt"
out_file = re_dir / "10_libc_callsite_context.txt"

targets = [
    "getenv", "popen", "pclose", "fopen", "fread", "fwrite",
    "fclose", "fseek", "ftell", "rewind", "malloc", "free",
    "sprintf", "printf", "puts", "fgets", "strcspn", "strstr"
]

lines = dis_file.read_text(errors="replace").splitlines()

with out_file.open("w", encoding="utf-8") as out:
    out.write("STEP 9 - libc callsite context\n")
    out.write("==============================\n\n")

    for i, line in enumerate(lines):
        if "call" not in line:
            continue

        matched = None
        for t in targets:
            if f"<{t}@plt>" in line:
                matched = t
                break

        if not matched:
            continue

        out.write("------------------------------------------------------------\n")
        out.write(f"Target: {matched}\n")
        out.write(f"Callsite line {i+1}: {line}\n")
        out.write("Context:\n")

        start = max(0, i - 14)
        end = min(len(lines), i + 16)

        for j in range(start, end):
            prefix = ">>> " if j == i else "    "
            out.write(f"{prefix}{j+1:06d}: {lines[j]}\n")

        out.write("\n")

print(out_file.read_text(encoding="utf-8"))
