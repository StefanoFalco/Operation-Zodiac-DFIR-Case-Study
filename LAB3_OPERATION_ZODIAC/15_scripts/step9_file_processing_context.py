from pathlib import Path

case_root = Path("/mnt/host_work/LAB3_OPERATION_ZODIAC")
re_dir = case_root / "08_malware_static_analysis" / "re_static"

dis_file = re_dir / "02_full_disassembly_intel.txt"
out_file = re_dir / "12_file_processing_context.txt"

lines = dis_file.read_text(errors="replace").splitlines()

keywords = [
    "<fopen@plt>",
    "<fread@plt>",
    "<fwrite@plt>",
    "<fseek@plt>",
    "<ftell@plt>",
    "<rewind@plt>",
    "<malloc@plt>",
    "<free@plt>",
]

with out_file.open("w", encoding="utf-8") as out:
    out.write("STEP 9 - File Processing Context\n")
    out.write("================================\n\n")

    seen_blocks = set()

    for i, line in enumerate(lines):
        if not any(k in line for k in keywords):
            continue

        block_start = max(0, i - 45)
        block_end = min(len(lines), i + 55)
        key = (block_start, block_end)

        if key in seen_blocks:
            continue

        seen_blocks.add(key)

        out.write("============================================================\n")
        out.write(f"Context around line {i+1}: {line}\n")
        out.write("============================================================\n")

        for j in range(block_start, block_end):
            prefix = ">>> " if j == i else "    "
            out.write(f"{prefix}{j+1:06d}: {lines[j]}\n")

        out.write("\n\n")

print(out_file.read_text(encoding="utf-8"))
