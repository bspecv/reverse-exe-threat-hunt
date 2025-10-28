# Threat Hunting Report — Reverse.exe SMB File Transfer

This repository contains artifacts and a write-up of a simulated reverse-shell payload delivery over SMB, detected by **Security Onion** (Suricata + Strelka + Zeek).

## TL;DR
- **Target:** `192.168.60.131` (Windows)
- **Method:** SMB admin share (`C$`) upload via `smbclient`
- **Payload:** `reverse.exe`
- **Detections:** Suricata SMB executable transfer (SIDs 2025699/2025701), Strelka YARA hit `CobaltStrike_Resources_Reverse64_Bin_v2_5_through_v4_x`
- **Hash Match:** Attacker SHA‑1 == Strelka SHA‑1 `008fd7e92d2adc6adc26e360d8fc10acf57d85aa`

## Activity Timeline (UTC)
- **2025-10-27 02:28:50** — Attacker uploaded `reverse.exe` to `C$` on `192.168.60.131`  
- **2025-10-27 02:28:51** — Suricata alerts SIDs **2025699**, **2025701**  
- **2025-10-27 02:28:51.158** — Strelka YARA match: `CobaltStrike_Resources_Reverse64_Bin_v2_5_through_v4_x`  
- **2025-10-27 02:29:00** — Analyst hash verification matches

## Indicators
- File Path: `/nsm/strelka/processed/SMB-Fmqwmr2bQ3F5tkdQ22-36fe4e898341654d008ea2f56bacfa8c.exe`  
- Size: 7,680 bytes  
- **MD5:** `36fe4e898341654d008ea2f56bacfa8c`  
- **SHA‑1:** `008fd7e92d2adc6adc26e360d8fc10acf57d85aa`  
- **SHA‑256:** `94df03c3e69de6850a2687b750e5e848dbfd835a79999942f96423ba5cf16729`  
- **PE Compile Time:** `2025-08-28 21:41:03`  
- **Imphash:** `c2d02fc98f1d75d7b9457468ec75da0e`

## Strelka File Analysis (Minimal)
```
Rule Name: CobaltStrike_Resources_Reverse64_Bin_v2_5_through_v4_x
Module:    strelka
Severity:  High
UUID:      CobaltStrike_Resources_Reverse64_Bin_v2_5_through_v4_x
Timestamp: 2025-10-27T02:28:51Z
SHA-1:     008fd7e92d2adc6adc26e360d8fc10acf57d85aa
```

## Screenshots
<p align="center">
  <img src="images/kali_smb.png" alt="Kali smbclient upload" width="75%"><br/>
  <em>Figure 1 — Attacker (Kali) using smbclient to upload reverse.exe and verify SHA‑1 hash.</em>
</p>

<p align="center">
  <img src="images/alerts.png" alt="Security Onion Alerts" width="75%"><br/>
  <em>Figure 2 — Security Onion Alerts showing Suricata and Strelka detections.</em>
</p>

<p align="center">
  <img src="images/correlation_data.png" alt="Correlation data" width="75%"><br/>
  <em>Figure 3 — Correlated Zeek and Strelka event data.</em>
</p>

<p align="center">
  <img src="images/zeek_logs.png" alt="Zeek logs" width="75%"><br/>
  <em>Figure 4 — Security Onion Hunt dashboard view showing Zeek SMB/conn activity 192.168.60.128 → 192.168.60.131:445.</em>
</p>

<p align="center">
  <img src="images/strelka_log_json.png" alt="Strelka JSON" width="75%"><br/>
  <em>Figure 5 — Strelka JSON view of YARA match and file metadata.</em>
</p>

## MITRE ATT&CK
- **T1021.002** — SMB/Windows Admin Shares *(Observed)*  
- **T1105** — Ingress Tool Transfer *(Observed)*  
- **T1059** — Command/Native Binary Execution *(Potential; not confirmed)*  
- **T1071** — Application Layer Protocol: Beacon *(Not Observed)*  

## How to Reproduce (Lab)
```bash
# Example command used in this lab
smbclient //192.168.60.131/C$ -U Administrator%hello1234 -c 'put reverse.exe'
# Hash verification
shasum reverse.exe
```

## Repo Layout
```
reports/  -> Word version with embedded screenshots
images/   -> Evidence screenshots
data/     -> Hashes, minimal Strelka JSON, and commands used
```

---
*Analyst: Michael Farthing*  •  *Environment: Security Onion — so-home*  •  *Date: 2025‑10‑27*
