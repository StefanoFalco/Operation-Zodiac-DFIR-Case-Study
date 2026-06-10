import re
from pathlib import Path

case_root = Path("/mnt/host_work/LAB3_OPERATION_ZODIAC")
bh = case_root / "02_working_copies" / "bash_history.copy"
out = case_root / "06_host_forensics"

data = bh.read_bytes()

# Extract printable ASCII runs.
runs = []
current = bytearray()
start = None

for i, b in enumerate(data):
    if 32 <= b <= 126 or b in (9, 10, 13):
        if start is None:
            start = i
        current.append(b)
    else:
        if start is not None and len(current) >= 3:
            runs.append((start, bytes(current)))
        current = bytearray()
        start = None

if start is not None and len(current) >= 3:
    runs.append((start, bytes(current)))

strings_file = out / "47_bash_history_printable_runs.txt"
commands_file = out / "48_bash_history_reconstructed_commands.txt"
flags_file = out / "49_bash_history_ctf_candidates.txt"
summary_file = out / "50_bash_history_summary.txt"

with strings_file.open("w", encoding="utf-8", errors="replace") as f:
    for off, raw in runs:
        text = raw.decode("utf-8", errors="replace")
        f.write(f"{off:08d}: {text}\n")

# Try to recover plausible shell commands.
text_blob = "\n".join(raw.decode("utf-8", errors="replace") for _, raw in runs)

# Split on common line boundaries but also preserve quoted CTF strings.
lines = []
for line in re.split(r"[\r\n]+", text_blob):
    line = line.strip()
    if line:
        lines.append(line)

cmd_patterns = [
    r"^whoami$",
    r"^ls\b.*",
    r"^wget\s+.*",
    r"^chmod\s+.*",
    r"^\./ransomware\b.*",
    r"^cat\s+.*",
    r"^cd\s+.*",
    r"^echo\s+.*",
    r"^exit$",
]

commands = []
for line in lines:
    for pat in cmd_patterns:
        if re.search(pat, line):
            commands.append(line)
            break

# Remove duplicates while preserving order.
seen = set()
dedup_commands = []
for c in commands:
    if c not in seen:
        seen.add(c)
        dedup_commands.append(c)

flags = re.findall(r"CTF\{[^}]+\}", text_blob)

with commands_file.open("w", encoding="utf-8") as f:
    if not dedup_commands:
        f.write("No clear shell commands reconstructed.\n")
    else:
        for i, cmd in enumerate(dedup_commands, 1):
            f.write(f"{i:02d}. {cmd}\n")

with flags_file.open("w", encoding="utf-8") as f:
    if not flags:
        f.write("No CTF{...} candidates found in bash_history.copy.\n")
    else:
        for flag in flags:
            f.write(flag + "\n")

with summary_file.open("w", encoding="utf-8") as f:
    f.write("STEP 5 - bash_history.copy Summary\n")
    f.write("==================================\n\n")
    f.write(f"File analysed: {bh}\n")
    f.write(f"Size: {len(data)} bytes\n")
    f.write(f"Printable runs found: {len(runs)}\n")
    f.write(f"Reconstructed shell commands: {len(dedup_commands)}\n")
    f.write(f"CTF candidates found: {len(flags)}\n\n")

    f.write("Reconstructed commands:\n")
    for i, cmd in enumerate(dedup_commands, 1):
        f.write(f"{i:02d}. {cmd}\n")

    f.write("\nCTF candidates:\n")
    if flags:
        for flag in flags:
            f.write(f"- {flag}\n")
    else:
        f.write("- none\n")

print(summary_file.read_text(encoding="utf-8"))
print("Generated files:")
print(strings_file)
print(commands_file)
print(flags_file)
print(summary_file)
