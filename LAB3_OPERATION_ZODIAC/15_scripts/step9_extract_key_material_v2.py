from pathlib import Path
import subprocess
import re

case_root = Path("/mnt/host_work/LAB3_OPERATION_ZODIAC")
bin_path = Path("/home/caine/LAB3_MALWARE_STATIC/ransomware_static_copy_local")
re_dir = case_root / "08_malware_static_analysis" / "re_static"
re_dir.mkdir(parents=True, exist_ok=True)

summary_file = re_dir / "20_key_material_analysis_summary.txt"
data_dump_file = re_dir / "21_data_section_dump.txt"
key_a_file = re_dir / "22_key_material_A_0x40c0.bin"
key_b_file = re_dir / "23_key_material_B_0x4100_len41.bin"
mask_file = re_dir / "24_derived_xor_mask_A_xor_B_repeating.bin"
candidate_file = re_dir / "25_malware_keymaterial_candidates.txt"
flag_file = re_dir / "26_malware_keymaterial_ctf_hits.txt"
passphrase_file = re_dir / "27_passphrase_candidates_from_malware_keymaterial.txt"

# Addresses inferred from objdump/disassembly:
#   first lookup table:  0x40c0
#   second lookup table: 0x4100
# The modulo arithmetic before the second lookup computes index % 41.
KEY_A_VA = 0x40c0
KEY_A_LEN = 0x4100 - 0x40c0   # corrected: 64 bytes, table before second table
KEY_B_VA = 0x4100
KEY_B_LEN = 41

def hexdump(data: bytes, base=0, width=16) -> str:
    rows = []
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        rows.append(f"{base+i:08x}: {hx:<{width*3}} {asc}")
    return "\n".join(rows)

def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if b in b"\t\r\n" or 32 <= b <= 126)
    return good / len(data)

def ascii_preview(data: bytes) -> str:
    return "".join(chr(b) if 32 <= b <= 126 else "." for b in data)

def extract_tokens(data: bytes):
    # conservative printable tokens useful as steghide candidates
    tokens = []
    for m in re.finditer(rb"[A-Za-z0-9_@!#$%+\-.,:{};/ ]{4,120}", data):
        s = m.group(0).decode("utf-8", errors="ignore").strip()
        if s and any(ch.isalpha() for ch in s):
            tokens.append(s)
    return tokens

def add_candidate(candidates, name: str, data: bytes):
    text = data.decode("utf-8", errors="replace")
    candidates.append({
        "name": name,
        "data": data,
        "text": text,
        "ratio": printable_ratio(data),
    })

if not bin_path.exists():
    raise SystemExit(f"[ERROR] Binary not found: {bin_path}")

blob = bin_path.read_bytes()

# Robust .data parsing from readelf -SW.
readelf_out = subprocess.check_output(
    ["readelf", "-SW", str(bin_path)],
    text=True,
    errors="replace"
)

data_vaddr = None
data_off = None
data_size = None

for line in readelf_out.splitlines():
    # Example:
    # [26] .data PROGBITS 00000000000040a0 0030a0 000089 00 WA 0 0 32
    m = re.search(
        r"\[\s*\d+\]\s+\.data\s+\S+\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)",
        line
    )
    if m:
        data_vaddr = int(m.group(1), 16)
        data_off = int(m.group(2), 16)
        data_size = int(m.group(3), 16)
        break

if data_vaddr is None:
    # Fallback from your previous section-header output.
    data_vaddr = 0x40a0
    data_off = 0x30a0
    data_size = 0x89

def va_to_file_offset(va: int) -> int:
    if not (data_vaddr <= va < data_vaddr + data_size):
        raise ValueError(
            f"VA 0x{va:x} outside .data range "
            f"0x{data_vaddr:x}-0x{data_vaddr+data_size:x}"
        )
    return data_off + (va - data_vaddr)

def extract_va(va: int, length: int) -> bytes:
    start = va_to_file_offset(va)
    end_va = va + length
    if end_va > data_vaddr + data_size:
        raise ValueError(
            f"Requested VA range 0x{va:x}-0x{end_va:x} exceeds .data end "
            f"0x{data_vaddr+data_size:x}"
        )
    return blob[start:start+length]

data_section = blob[data_off:data_off + data_size]
key_a = extract_va(KEY_A_VA, KEY_A_LEN)
key_b = extract_va(KEY_B_VA, KEY_B_LEN)

data_dump_file.write_text(hexdump(data_section, base=data_vaddr) + "\n", encoding="utf-8")
key_a_file.write_bytes(key_a)
key_b_file.write_bytes(key_b)

# Malware algorithm inferred:
# encrypted_or_output_byte = input_byte XOR key_A[i] XOR key_B[i % 41]
#
# For key analysis we build masks using key_A with key_B repeated.
mask_a64_b41 = bytes(key_a[i] ^ key_b[i % KEY_B_LEN] for i in range(KEY_A_LEN))
mask_file.write_bytes(mask_a64_b41)

candidates = []
flags = []

add_candidate(candidates, "raw_key_A_64_ascii", key_a)
add_candidate(candidates, "raw_key_B_41_ascii", key_b)
add_candidate(candidates, "mask_key_A_64_xor_key_B_repeating", mask_a64_b41)

# Try B shifted against A. Useful if indexing starts from a shifted position.
for shift in range(KEY_B_LEN):
    shifted = bytes(key_a[i] ^ key_b[(i + shift) % KEY_B_LEN] for i in range(KEY_A_LEN))
    add_candidate(candidates, f"mask_key_A_64_xor_key_B_shift_{shift}", shifted)

# Try decoding windows of .data with B and with mask; small, controlled, not brute force.
for start in range(0, len(data_section)):
    max_len = min(96, len(data_section) - start)
    for ln in range(8, max_len + 1):
        window = data_section[start:start+ln]

        b_dec = bytes(window[i] ^ key_b[i % KEY_B_LEN] for i in range(ln))
        if b"CTF{" in b_dec:
            add_candidate(candidates, f"data_window_0x{data_vaddr+start:x}_len_{ln}_xor_key_B", b_dec)

        a_dec = bytes(window[i] ^ key_a[i % KEY_A_LEN] for i in range(ln))
        if b"CTF{" in a_dec:
            add_candidate(candidates, f"data_window_0x{data_vaddr+start:x}_len_{ln}_xor_key_A", a_dec)

        m_dec = bytes(window[i] ^ mask_a64_b41[i % KEY_A_LEN] for i in range(ln))
        if b"CTF{" in m_dec:
            add_candidate(candidates, f"data_window_0x{data_vaddr+start:x}_len_{ln}_xor_mask", m_dec)

# Collect CTF hits from every candidate.
for c in candidates:
    for m in re.findall(r"CTF\{[^}]+\}", c["text"]):
        flags.append((c["name"], m))

# Write candidate report.
with candidate_file.open("w", encoding="utf-8") as f:
    f.write("STEP 9G-V2 - Corrected Malware Key Material Candidates\n")
    f.write("=====================================================\n\n")

    f.write("Reason for correction:\n")
    f.write("- key_A is treated as 64 bytes from 0x40c0 to 0x40ff.\n")
    f.write("- key_B is treated as 41 bytes from 0x4100 to 0x4128.\n")
    f.write("- The previous interpretation risked merging key_B into key_A.\n\n")

    f.write(f"Binary: {bin_path}\n")
    f.write(f".data vaddr: 0x{data_vaddr:x}\n")
    f.write(f".data file offset: 0x{data_off:x}\n")
    f.write(f".data size: 0x{data_size:x} ({data_size} bytes)\n\n")

    f.write(f"key_A: VA 0x{KEY_A_VA:x}, len {KEY_A_LEN} bytes\n")
    f.write(hexdump(key_a, base=KEY_A_VA))
    f.write("\nASCII preview:\n")
    f.write(ascii_preview(key_a))
    f.write("\n\n")

    f.write(f"key_B: VA 0x{KEY_B_VA:x}, len {KEY_B_LEN} bytes\n")
    f.write(hexdump(key_b, base=KEY_B_VA))
    f.write("\nASCII preview:\n")
    f.write(ascii_preview(key_b))
    f.write("\n\n")

    f.write("Derived mask key_A XOR key_B repeating:\n")
    f.write(hexdump(mask_a64_b41, base=0))
    f.write("\nASCII preview:\n")
    f.write(ascii_preview(mask_a64_b41))
    f.write("\n\n")

    f.write("Candidate outputs:\n")
    for c in candidates:
        f.write("------------------------------------------------------------\n")
        f.write(f"Name: {c['name']}\n")
        f.write(f"Length: {len(c['data'])}\n")
        f.write(f"Printable ratio: {c['ratio']:.2f}\n")
        f.write("Hexdump:\n")
        f.write(hexdump(c["data"], base=0))
        f.write("\nASCII:\n")
        f.write(c["text"])
        f.write("\n\n")

with flag_file.open("w", encoding="utf-8") as f:
    if not flags:
        f.write("No CTF{...} hits found in corrected key-material extraction.\n")
    else:
        seen = set()
        for name, flag in flags:
            if (name, flag) in seen:
                continue
            seen.add((name, flag))
            f.write(f"{name}: {flag}\n")

# Build steghide candidate passphrases from readable material.
pass_candidates = []
for data in [key_a, key_b, mask_a64_b41]:
    pass_candidates.extend(extract_tokens(data))
    pass_candidates.append(data.hex())

for c in candidates:
    if c["ratio"] >= 0.70:
        pass_candidates.extend(extract_tokens(c["data"]))

# Add compact hex candidates.
pass_candidates.extend([
    key_a[:16].hex(),
    key_b[:16].hex(),
    mask_a64_b41[:16].hex(),
])

# Deduplicate.
seen = set()
dedup = []
for item in pass_candidates:
    item = item.strip()
    if not item:
        continue
    if len(item) > 160:
        continue
    if item not in seen:
        seen.add(item)
        dedup.append(item)

passphrase_file.write_text("\n".join(dedup) + "\n", encoding="utf-8")

with summary_file.open("w", encoding="utf-8") as f:
    f.write("STEP 9G-V2 - Corrected Key Material Extraction Summary\n")
    f.write("=====================================================\n\n")
    f.write(f"Binary: {bin_path}\n")
    f.write(f".data vaddr: 0x{data_vaddr:x}\n")
    f.write(f".data file offset: 0x{data_off:x}\n")
    f.write(f".data size: {data_size} bytes\n\n")
    f.write(f"key_A: VA 0x{KEY_A_VA:x}, length {KEY_A_LEN} bytes\n")
    f.write(f"key_B: VA 0x{KEY_B_VA:x}, length {KEY_B_LEN} bytes\n\n")
    f.write("Inferred transformation:\n")
    f.write("output_byte = input_byte XOR key_A[i] XOR key_B[i % 41]\n\n")
    f.write("Correction note:\n")
    f.write("key_A is not extended through key_B; it is treated as the 64-byte table before 0x4100.\n\n")
    f.write("CTF hits:\n")
    if flags:
        for name, flag in flags:
            f.write(f"- {name}: {flag}\n")
    else:
        f.write("- none found\n")
    f.write(f"\nSteghide passphrase candidates generated: {len(dedup)}\n")

print(summary_file.read_text(encoding="utf-8"))
print("========== CTF HITS ==========")
print(flag_file.read_text(encoding="utf-8"))
print("========== FIRST PASSPHRASE CANDIDATES ==========")
for i, line in enumerate(dedup[:40], 1):
    print(f"{i:02d}. {line}")
if len(dedup) > 40:
    print(f"... {len(dedup)-40} more candidates saved in {passphrase_file}")
