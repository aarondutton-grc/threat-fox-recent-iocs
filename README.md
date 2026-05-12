# ThreatFox IOC Feed

Queries the [ThreatFox API](https://threatfox.abuse.ch/api/) for recent Indicators of Compromise (IOCs) and outputs them to a color-coded terminal display and a timestamped CSV file.

---

## Features

- Fetches IOCs reported within the last 1–7 days via the ThreatFox REST API
- Color-coded terminal output by threat type (🔴 C2/botnet, 🟡 payload delivery, 🔵 other)
- Exports a timestamped CSV with 13 fields including IOC ID, malware family, confidence level, reporter, and tags
- API key managed via `.env` — never hardcoded
- Configurable lookback window via environment variable

---

## Requirements

- Python 3.7+
- [ThreatFox account](https://threatfox.abuse.ch/) and API key
- Dependencies:

```
pip install urllib3 python-dotenv
```

---

## Configuration

Create a `.env` file in the same directory as the script:

```
THREATFOX_API_KEY=your_api_key_here
THREATFOX_DAYS=1
```

| Variable | Required | Description |
|---|---|---|
| `THREATFOX_API_KEY` | Yes | Your ThreatFox API key |
| `THREATFOX_DAYS` | No | Lookback window in days (1–7, default: 1) |

> **Note:** Use a registered ThreatFox account key for full results. The anonymous key returns limited or delayed data.

---

## Usage

```bash
python threatfox_iocs.py
```

### Sample Output

```
======================================================================
  ThreatFox IOC Report — Last 1 Day(s)  |  Status: ok
  Total IOCs: 127
======================================================================

[001] 142.93.142.120:25001
       Type       : ip:port
       Threat     : botnet_cc
       Malware    : apk.kimwolf
       Confidence : 100%
       First Seen : 2026-05-07 14:38:03 UTC
       Reporter   : Bitsight
       Tags       : c2, kimwolf

[002] https://fourdigs.cyou
       Type       : url
       Threat     : botnet_cc
       Malware    : win.lumma
       Confidence : 75%
       First Seen : 2026-05-07 14:50:36 UTC
       Reporter   : abuse_ch
       Tags       : Lumma
```

### CSV Output

A timestamped CSV is written to the script's directory on every successful run:

```
threatfox_iocs_20260507_143022.csv
```

Columns: `ioc_id`, `ioc`, `ioc_type`, `threat_type`, `malware`, `malware_alias`, `malware_printable`, `confidence_level`, `first_seen`, `last_seen`, `reporter`, `reference`, `tags`

---

## Known Limitations

- The API returns a maximum of 1,000 IOCs per request. High-volume days may silently truncate results — no pagination is implemented.
- `THREATFOX_DAYS` must be between 1 and 7. Values outside this range are not validated locally and may be silently clamped or rejected by the API.
- CSV is always written to the script's directory, not the working directory, regardless of where the script is called from.
- ANSI color codes require a VT100-compatible terminal. On Windows, use Windows Terminal or VS Code, or enable `ENABLE_VIRTUAL_TERMINAL_PROCESSING` in Command Prompt.

---

## Skills Demonstrated

- REST API integration with authentication headers
- Environment variable management with `python-dotenv`
- JSON parsing and field normalization (API field remapping: `id` → `ioc_id`)
- CSV export with `DictWriter` and multi-value field flattening
- ANSI terminal formatting for operational readability
- Defensive coding: startup key validation, graceful empty-result handling

---

## Data Source

IOC data provided by [ThreatFox](https://threatfox.abuse.ch/) (abuse.ch). Data is community-contributed and licensed under [CC0](https://creativecommons.org/publicdomain/zero/1.0/).

---

## Author

Aaron Dutton — MIT License
