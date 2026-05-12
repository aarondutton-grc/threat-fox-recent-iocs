"""
ThreatFox Recent IOCs
==========================

The ThreatFox API is purpose-built for threat intel sharing
(IOCs, malware families, C2 infrastructure, confidence scoring, reporter attribution)
this script displays them to the screen
each IOC prints in a clean labeled block with ANSI color coding:
🔴 Red for C2/botnet indicators
🟡 Yellow for payload/delivery threats
🔵 Cyan for everything else

CSV export — automatically writes a timestamped file (e.g. threatfox_iocs_20260507_143022.csv)
to the same directory as the script, with columns for all the key fields:
IOC value, type, threat type, malware, confidence level, first/last seen, reporter, reference, and tags.

Config:
expects
THREATFOX_API_KEY
THREATFOX_DAYS=1
in .env
THREATFOX_DAYS can be 1 to 7
defaults to 1 day

Notes:
- THREATFOX_DAYS must be 1–7; values outside this range are not validated locally
  and may be silently clamped or rejected by the API
- Use a registered ThreatFox account API key for full results; the anonymous key
  (00000...) returns limited/delayed data
- API returns a maximum of 1000 IOCs per request; no pagination is implemented —
  high-volume days may silently truncate results
- CSV is always written to the script's directory, not the working directory
- ANSI color codes require a VT100-compatible terminal; on Windows, enable via
  'ENABLE_VIRTUAL_TERMINAL_PROCESSING' or run in Windows Terminal / VS Code

Author: Aaron Dutton
License: MIT


"""
import urllib3
import json
import csv
import os
from datetime import datetime
from dotenv import load_dotenv

load_dotenv()

# --- Config ---
API_KEY = os.getenv("THREATFOX_API_KEY")
DAYS    = int(os.getenv("THREATFOX_DAYS", 1))
OUTPUT_DIR = os.path.dirname(os.path.abspath(__file__))

if not API_KEY:
    raise ValueError("THREATFOX_API_KEY not set — add it to your .env file")

# --- Fetch IOCs ---
headers = {"Auth-Key": API_KEY}
pool = urllib3.HTTPSConnectionPool('threatfox-api.abuse.ch', port=443, maxsize=50, headers=headers)

data = json.dumps({'query': 'get_iocs', 'days': DAYS})
response = pool.request("POST", "/api/v1/", body=data)
result = json.loads(response.data.decode("utf-8", "ignore"))

query_status = result.get("query_status", "unknown")
iocs = result.get("data", [])

# --- Pretty Print ---
CYAN   = "\033[96m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
RED    = "\033[91m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

THREAT_COLORS = {
    "botnet_cc":    RED,
    "payload":      YELLOW,
    "payload_delivery": YELLOW,
    "c2":           RED,
}

print(f"\n{BOLD}{'='*70}{RESET}")
print(f"{BOLD}  ThreatFox IOC Report — Last {DAYS} Day(s)  |  Status: {GREEN}{query_status}{RESET}")
print(f"{BOLD}  Total IOCs: {len(iocs)}{RESET}")
print(f"{BOLD}{'='*70}{RESET}\n")

for i, ioc in enumerate(iocs, 1):
    ioc_type  = ioc.get("ioc_type", "N/A")
    ioc_value = ioc.get("ioc", "N/A")
    threat    = ioc.get("threat_type", "N/A")
    malware   = ioc.get("malware", "N/A")
    confidence= ioc.get("confidence_level", "N/A")
    first_seen= ioc.get("first_seen", "N/A")
    reporter  = ioc.get("reporter", "N/A")
    tags      = ", ".join(ioc.get("tags") or []) or "—"

    color = THREAT_COLORS.get(threat, CYAN)

    print(f"{BOLD}[{i:03d}] {color}{ioc_value}{RESET}")
    print(f"       Type       : {ioc_type}")
    print(f"       Threat     : {color}{threat}{RESET}")
    print(f"       Malware    : {malware}")
    print(f"       Confidence : {confidence}%")
    print(f"       First Seen : {first_seen}")
    print(f"       Reporter   : {reporter}")
    print(f"       Tags       : {tags}")
    print()

# --- CSV Export ---
if iocs:
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_path = os.path.join(OUTPUT_DIR, f"threatfox_iocs_{timestamp}.csv")

    fieldnames = [
        "ioc_id", "ioc", "ioc_type", "threat_type", "malware",
        "malware_alias", "malware_printable", "confidence_level",
        "first_seen", "last_seen", "reporter", "reference", "tags"
    ]

    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for ioc in iocs:
            row = dict(ioc)
            row["ioc_id"] = ioc.get("id", "")   # API field is 'id', not 'ioc_id'
            row["tags"]   = ", ".join(ioc.get("tags") or [])
            writer.writerow(row)

    print(f"{GREEN}{BOLD}✔  CSV exported:{RESET} {csv_path}")
else:
    print(f"{YELLOW}No IOCs returned for the past {DAYS} day(s).{RESET}")
