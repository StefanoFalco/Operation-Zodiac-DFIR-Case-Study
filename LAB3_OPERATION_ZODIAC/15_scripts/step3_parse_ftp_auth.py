import csv
from pathlib import Path
from datetime import datetime, timezone

case_root = Path("/mnt/host_work/LAB3_OPERATION_ZODIAC")
out = case_root / "05_network_forensics"

ftp_file = out / "20_ftp_full_events.tsv"

attempts = []
current_user = {}
pending_pass = {}

with ftp_file.open("r", encoding="utf-8", errors="replace", newline="") as f:
    reader = csv.DictReader(f, delimiter="|", quotechar='"')
    for row in reader:
        stream = row.get("tcp.stream", "")
        cmd = row.get("ftp.request.command", "")
        arg = row.get("ftp.request.arg", "")
        code = row.get("ftp.response.code", "")
        resp = row.get("ftp.response.arg", "")

        if cmd == "USER":
            current_user[stream] = {
                "user": arg,
                "user_frame": row.get("frame.number", ""),
                "user_time": row.get("frame.time", ""),
                "user_epoch": row.get("frame.time_epoch", ""),
                "src": row.get("ip.src", ""),
                "srcport": row.get("tcp.srcport", ""),
                "dst": row.get("ip.dst", ""),
                "dstport": row.get("tcp.dstport", "")
            }

        elif cmd == "PASS":
            u = current_user.get(stream, {})
            attempt = {
                "tcp_stream": stream,
                "user": u.get("user", ""),
                "user_frame": u.get("user_frame", ""),
                "user_time": u.get("user_time", ""),
                "pass_frame": row.get("frame.number", ""),
                "pass_time": row.get("frame.time", ""),
                "pass_epoch": row.get("frame.time_epoch", ""),
                "src": row.get("ip.src", ""),
                "srcport": row.get("tcp.srcport", ""),
                "dst": row.get("ip.dst", ""),
                "dstport": row.get("tcp.dstport", ""),
                "password": arg,
                "response_frame": "",
                "response_time": "",
                "response_code": "",
                "response_text": ""
            }
            attempts.append(attempt)
            pending_pass[stream] = attempt

        elif code:
            pending = pending_pass.get(stream)
            if pending and not pending["response_code"]:
                pending["response_frame"] = row.get("frame.number", "")
                pending["response_time"] = row.get("frame.time", "")
                pending["response_code"] = code
                pending["response_text"] = resp
                pending_pass.pop(stream, None)

auth_csv = out / "21_ftp_auth_attempts.csv"
fields = [
    "tcp_stream", "user", "user_frame", "user_time",
    "pass_frame", "pass_time", "src", "srcport", "dst", "dstport",
    "password", "response_frame", "response_time",
    "response_code", "response_text"
]

with auth_csv.open("w", encoding="utf-8", newline="") as f:
    writer = csv.DictWriter(f, fieldnames=fields)
    writer.writeheader()
    for a in attempts:
        writer.writerow({k: a.get(k, "") for k in fields})

successes = [a for a in attempts if a.get("response_code") == "230"]
failures = [a for a in attempts if a.get("response_code") == "530"]
ctf_candidates = [a for a in attempts if "CTF{" in a.get("password", "")]
decoys = [a for a in ctf_candidates if a.get("response_code") != "230"]

summary = out / "22_ftp_auth_summary.txt"
with summary.open("w", encoding="utf-8") as f:
    f.write("STEP 3 - FTP Authentication Summary\n")
    f.write("===================================\n\n")
    f.write(f"Total PASS attempts parsed: {len(attempts)}\n")
    f.write(f"Successful logins, response 230: {len(successes)}\n")
    f.write(f"Failed logins, response 530: {len(failures)}\n")
    f.write(f"CTF-like password candidates: {len(ctf_candidates)}\n")
    f.write(f"CTF-like decoys rejected: {len(decoys)}\n\n")

    users = {}
    for a in attempts:
        users[a.get("user", "")] = users.get(a.get("user", ""), 0) + 1

    f.write("Attempts by username:\n")
    for user, count in sorted(users.items(), key=lambda x: (-x[1], x[0])):
        f.write(f"- {user}: {count}\n")

    f.write("\nSuccessful logins:\n")
    for a in successes:
        f.write(
            f"- stream={a['tcp_stream']} user={a['user']} "
            f"PASS_FRAME={a['pass_frame']} RESPONSE_FRAME={a['response_frame']} "
            f"PASS={a['password']} RESPONSE={a['response_code']} {a['response_text']}\n"
        )

    f.write("\nCTF-like candidates:\n")
    for a in ctf_candidates:
        verdict = "GENUINE_CANDIDATE" if a.get("response_code") == "230" else "DECOY_REJECTED"
        f.write(
            f"- {verdict}: stream={a['tcp_stream']} user={a['user']} "
            f"PASS_FRAME={a['pass_frame']} RESPONSE_FRAME={a['response_frame']} "
            f"PASS={a['password']} RESPONSE={a['response_code']} {a['response_text']}\n"
        )

success_file = out / "23_ftp_successful_logins.txt"
with success_file.open("w", encoding="utf-8") as f:
    for a in successes:
        f.write(
            f"stream={a['tcp_stream']} user={a['user']} "
            f"pass_frame={a['pass_frame']} response_frame={a['response_frame']} "
            f"password={a['password']} response={a['response_code']} {a['response_text']}\n"
        )

decoy_file = out / "24_ftp_decoy_flags.txt"
with decoy_file.open("w", encoding="utf-8") as f:
    for a in decoys:
        f.write(
            f"stream={a['tcp_stream']} user={a['user']} "
            f"pass_frame={a['pass_frame']} response_frame={a['response_frame']} "
            f"password={a['password']} response={a['response_code']} {a['response_text']}\n"
        )

print(summary.read_text(encoding="utf-8"))
print("\nGenerated files:")
print(auth_csv)
print(summary)
print(success_file)
print(decoy_file)
