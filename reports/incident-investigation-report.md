# The Finance Trail
## A Multi-Source Incident Response Investigation

**Investigation type:** Simulated SOC / Digital Forensics and Incident Response (DFIR)  
**SIEM platform:** Splunk Enterprise  
**Organization:** Vantara Financial Group 
**Scenario source:** TryHackMe simulated investigation exercise  
**Analyst:** Martha Waithaka

---

## 1. Executive Summary

This investigation examined suspicious activity involving a finance workstation at the fictional Vantara Financial Group. Email, web server, Windows endpoint, and network telemetry were correlated in Splunk to reconstruct the sequence of observed activity.

The investigation identified an email associated with `lawson-rowe-review.com`, followed by a browser request for `Disclosure_Schedule_Update.zip`. Subsequent endpoint telemetry recorded execution of an executable from the extracted archive directory, scheduled task creation, and activity involving an unfamiliar sync client.

Further investigation established that `VantaraSync.exe` launched PowerShell to create an archive of files in the user's `BoardReview` directory. Sysmon recorded the creation of `review_notes_2026.zip`, and Suricata recorded a successful SMB2 WRITE operation involving the same filename to an internal file server.

The evidence establishes a sequence of suspicious endpoint execution and file-handling activity. The behavior is consistent with unauthorized file collection and movement. However, the available telemetry does not independently establish the actor's intent or prove external data exfiltration.

## 2. Scenario and Investigation Scope

The investigation is based on a TryHackMe simulated SOC exercise involving the fictional Vantara Financial Group.

The objective was to reconstruct activity surrounding a suspected workstation compromise by correlating multiple telemetry sources:

- Postfix email logs.
- Nginx web server access logs.
- Windows Sysmon events.
- Windows Security events.
- Windows Filtering Platform (WFP) connection events.
- Suricata network telemetry.

The investigation focused on the relationship between the suspicious email, the downloaded archive, subsequent process execution, scheduled task activity, PowerShell execution, archive creation, and SMB file transfer.

The analysis emphasizes event correlation, process ancestry, timeline reconstruction, and evidence-based assessment.

## 3. Investigation Findings

### 3.1 Email and web activity

Postfix telemetry recorded an email associated with the following details:

| Field | Observed value |
|---|---|
| Sender | `amelia.hart@lawson-rowe-review.com` |
| Queue ID | `D2898CA1EE` |
| Message-ID | `20261009022902.06.1a247614eaf9@lawson-rowe-review.com` |
| Timestamp | 2026-10-09 02:29:02 UTC |
| Recipients queued | 1 |

The queue record showed one recipient queued. The available evidence does not independently establish successful delivery or identify the recipient.

![Screenshot 02 — Postfix sender and queue information](https://github.com/user-attachments/assets/06c25fe8-3b32-4281-8d83-c02dbe0941b6)

The Postfix cleanup event provided the Message-ID associated with the email.

![Screenshot 11 — Postfix cleanup event and Message-ID](https://github.com/user-attachments/assets/b5b954d2-7d4e-46a2-86ff-3894481ff67e)

Nginx telemetry subsequently recorded an HTTP GET request for:

`/downloads/Disclosure_Schedule_Update.zip`

The request was made to `lawson-rowe-review.com` from client IP `10.81.70.254`. The server returned HTTP status `200`.

| Field | Observed value |
|---|---|
| Timestamp | 2026-10-09 02:33:16 UTC |
| Client IP | `10.81.70.254` |
| Destination server | `198.51.100.27` |
| HTTP method | GET |
| Requested resource | `/downloads/Disclosure_Schedule_Update.zip` |
| HTTP status | 200 |

![Screenshot 01 — Nginx request for Disclosure_Schedule_Update.zip](https://github.com/user-attachments/assets/81adc2e8-c01a-42a2-8249-5523e578bd24)

The matching domain in the email and web activity establishes a connection between the two observed events. However, the available logs do not establish the email's contents or conclusively prove that it caused the download.

### 3.2 Browser execution and suspicious process activity

Sysmon Event ID 1 recorded Chrome opening the review page under the account `VAN-FIN-WS-014\maya.chen`.

The process event identified:

- **Process:** `chrome.exe`
- **Parent process:** `VantaraFinancePortal.exe`
- **Workstation:** `VAN-FIN-WS-014`
- **User:** `maya.chen`

Notably, Chrome was launched by `VantaraFinancePortal.exe`, an application associated with Vantara's Finance Client. This parent-child relationship is worth investigating in the context of the external review-page access. The available telemetry does not establish whether this behavior was legitimate or malicious.

![Screenshot 03 — Chrome process creation and parent process](https://github.com/user-attachments/assets/80b091c6-02a2-4ea0-bbc5-ba8db43c2714)

A broad ZIP-related search was used to identify relevant file and process activity across the indexed events:

```spl
index=* *zip*
| table _time CommandLine EventID Image ProcessID User
```

The results helped identify the archive-related activity that was subsequently narrowed to `Disclosure_Schedule_Update.zip`.

Focused filtering and chronological sorting exposed the sequence of endpoint events associated with that archive:

```spl
index=* *Disclosure_Schedule_Update.zip*
| table _time CommandLine EventID Image ProcessID User
| sort _time
```

The results showed execution of `ledgerdrop.exe` from the extracted archive directory:

`C:\Users\maya.chen\AppData\Local\Temp\1\Temp1_Disclosure_Schedule_Update.zip\ledgerdrop.exe`

Related process telemetry recorded `rundll32.exe`, `schtasks.exe`, and `VantaraSync.exe`.

The `rundll32.exe` command invoked the Programs and Features Control Panel applet through `shell32.dll,Control_RunDLL appwiz.cpl`. Its parent process was `ledgerdrop.exe`. This establishes the process relationship, but does not establish that a program was successfully installed or removed.

The scheduled task command recorded the following configuration:

| Field | Observed value |
|---|---|
| Task name | `VantaraUpdateCheck` |
| Schedule | Daily |
| Start time | 03:15 |
| Action | `VantaraSync.exe --sync` |

The task configuration indicates that the sync client was configured for scheduled execution. This is persistence-related behavior and is relevant to the investigation.

![Screenshot 05 — Executable activity and scheduled task creation](https://github.com/user-attachments/assets/941c8478-3c90-43d2-b74f-3d44dc35fc10)

To summarize matching process activity, an aggregation search was also used:

```spl
index=* *Disclosure_Schedule_Update.zip*
| stats count by _time, CommandLine, EventID, Image
```

This helped organize the related process events by timestamp, command line, event ID, and executable.

### 3.3 VantaraSync network activity

Windows Filtering Platform Event ID 5156 recorded permitted network connections associated with `VantaraSync.exe`.

One observed connection was:

| Field | Observed value |
|---|---|
| Process | `VantaraSync.exe` |
| Timestamp | 2026-10-09 02:34:13 UTC |
| Source | `10.81.70.254:50611` |
| Destination | `203.0.113.45:80` |
| Protocol | TCP |

Additional connections involving the same process were also observed.

![Screenshot 07 — WFP connections attributed to VantaraSync.exe](https://github.com/user-attachments/assets/44ff1953-6bc9-4313-a41d-5fcc324ade13)

These events establish that Windows permitted network connections associated with the sync client. They do not independently establish the purpose of the connections or confirm command-and-control activity.

### 3.4 PowerShell execution and archive creation

At approximately 02:53:28 UTC, Sysmon recorded PowerShell execution under the `maya.chen` account.

The process ancestry was:

`VantaraSync.exe → powershell.exe → conhost.exe`

The PowerShell process was launched by:

`C:\Users\maya.chen\AppData\Local\VantaraSync\VantaraSync.exe`

Its command line included:

```powershell
"powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Compress-Archive -Path 'C:\Users\maya.chen\Documents\BoardReview\*' -DestinationPath 'C:\Users\maya.chen\Documents\review_notes_2026.zip' -Force"
```

The command was configured to compress the contents of the `BoardReview` directory into `review_notes_2026.zip`.

The use of `-NoProfile`, `-NonInteractive`, and `-ExecutionPolicy Bypass` forms part of the recorded execution context. The central operation was `Compress-Archive`, which created a ZIP archive from the specified directory contents.

The parent process was `VantaraSync.exe`, linking the archive operation to the sync client process.

![Screenshot 08 — PowerShell execution and process ancestry](https://github.com/user-attachments/assets/58e07844-a908-4644-954d-c6bb0e8d9930)

Sysmon Event ID 11 subsequently recorded creation of:

`C:\Users\maya.chen\Documents\review_notes_2026.zip`

The event identified PowerShell as the creating process.

![Screenshot 09 — Sysmon file creation for review_notes_2026.zip](https://github.com/user-attachments/assets/763f7979-58f2-404e-8c03-a16b86c5d888)

Together, the process and file-creation events establish that PowerShell was used to create the archive and that the resulting file appeared on the workstation.

### 3.5 SMB file transfer

Suricata recorded a successful SMB2 WRITE operation involving `review_notes_2026.zip`.

| Field | Observed value |
|---|---|
| Source | `10.81.70.254:50677` |
| Destination | `10.81.72.63:445` |
| Protocol | SMB over TCP |
| Operation | `SMB2_COMMAND_WRITE` |
| Status | `STATUS_SUCCESS` |
| Filename | `review_notes_2026.zip` |
| Timestamp | 2026-10-09 02:53:40 UTC |

![Screenshot 12 — Successful SMB2 WRITE operation](https://github.com/user-attachments/assets/635fd9de-4112-4916-8dd7-4cfa0fa098ea)

The archive's local creation was recorded at approximately 02:53:29 UTC, followed by the successful SMB write at approximately 02:53:40 UTC.

The matching filename and sequence support a connection between local archive creation and the subsequent SMB file operation. The destination is an internal IP address; this evidence does not establish external exfiltration.

## 4. Investigation Timeline

All times are UTC on 2026-10-09.

| Time | Observed activity |
|---|---|
| 02:29:02 | Postfix records email associated with `lawson-rowe-review.com`. |
| 02:33:13 | Chrome launches the review page. |
| 02:33:16 | Nginx records a successful request for `Disclosure_Schedule_Update.zip`. |
| 02:33:25 | `ledgerdrop.exe`, `rundll32.exe`, and `schtasks.exe` process activity is recorded. |
| 02:33:26 | `VantaraSync.exe` starts. |
| 02:34:13 | WFP records permitted network activity associated with `VantaraSync.exe`. |
| 02:53:28 | `VantaraSync.exe` launches PowerShell to create an archive. |
| 02:53:29 | Sysmon records creation of `review_notes_2026.zip`. |
| 02:53:40 | Suricata records a successful SMB2 WRITE for the archive. |

A separate BITS download involving `Quarterly_Close_Templates.zip` was also observed earlier in the endpoint telemetry. It is documented as a separate event and is not treated as part of the `Disclosure_Schedule_Update.zip` execution chain without further evidence connecting the two.

## 5. Indicators and Investigative Artifacts

The following table consolidates relevant artifacts identified during the investigation. These are investigative indicators and artifacts; their inclusion does not mean each one is independently confirmed malicious.

| Type | Value | Where observed |
|---|---|---|
| Email domain | `lawson-rowe-review.com` | Postfix, Nginx |
| Email sender | `amelia.hart@lawson-rowe-review.com` | Postfix |
| Message-ID | `20261009022902.06.1a247614eaf9@lawson-rowe-review.com` | Postfix cleanup |
| Client IP | `10.81.70.254` | Nginx, WFP, Suricata |
| Web server IP | `198.51.100.27` | Nginx |
| Network destination | `203.0.113.45:80` | WFP Event ID 5156 |
| Requested URL path | `/downloads/Disclosure_Schedule_Update.zip` | Nginx |
| Downloaded archive | `Disclosure_Schedule_Update.zip` | Nginx, endpoint events |
| Executable | `ledgerdrop.exe` | Sysmon |
| Executable path | `C:\Users\maya.chen\AppData\Local\Temp\1\Temp1_Disclosure_Schedule_Update.zip\ledgerdrop.exe` | Sysmon process creation |
| Sync client | `VantaraSync.exe` | Sysmon, WFP |
| Scheduled task | `VantaraUpdateCheck` | `schtasks.exe` command line |
| Scheduled action | `VantaraSync.exe --sync` | Scheduled task command line |
| Scheduled trigger | Daily at 03:15 | Scheduled task command line |
| Archive created | `review_notes_2026.zip` | Sysmon Event ID 11 |
| Internal destination | `10.81.72.63:445` | Suricata SMB2 WRITE |

## 6. MITRE ATT&CK Mapping

The following techniques describe behaviors observed or potentially indicated by the telemetry. Mappings are qualified where the available evidence does not establish every part of a technique.

| Technique | Name | Evidence and assessment |
|---|---|---|
| T1566 | Phishing | Email activity and a related review domain were observed. Phishing is a possible interpretation, but the message contents and delivery context are not established. |
| T1204.002 | User Execution: Malicious File | Execution of `ledgerdrop.exe` from the extracted archive was observed. The available evidence does not independently establish the precise user interaction or prove the file was malicious. |
| T1053.005 | Scheduled Task/Job: Scheduled Task | `schtasks.exe` created `VantaraUpdateCheck`, configured to run daily at 03:15 and execute `VantaraSync.exe --sync`. |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Sysmon recorded PowerShell execution and its archive command. |
| T1560.001 | Archive Collected Data: Archive via Utility | `Compress-Archive` was used to create a ZIP archive from the `BoardReview` directory. |

SMB activity was observed, but the successful file write alone does not establish lateral movement or use of an administrative share. No SMB lateral-movement technique is assigned on the basis of this event alone.

## 7. Confidence Assessment

**High confidence — Observed events**

- Postfix recorded an email associated with `lawson-rowe-review.com`.
- Chrome accessed the review page, and Nginx recorded a successful request for the ZIP archive.
- Endpoint telemetry recorded execution of `ledgerdrop.exe` and related process activity, including scheduled task creation.
- `VantaraSync.exe` was configured for scheduled execution through `VantaraUpdateCheck`.
- `VantaraSync.exe` launched PowerShell.
- PowerShell executed an archive command targeting the `BoardReview` directory.
- Sysmon recorded creation of `review_notes_2026.zip`.
- Suricata recorded a successful SMB2 WRITE involving the same archive filename.

**Moderate confidence — Overall interpretation**

The sequence is consistent with suspicious execution, file collection, and movement to an internal file server. The relationship between the sync client, archive creation, and SMB activity is supported by process ancestry, timestamps, and matching filenames. However, authorization and intent have not been independently established.

**Not established by the available evidence**

- The email's contents and whether it was successfully delivered to the intended recipient.
- Whether the observed activity was authorized.
- The exact contents of the archive.
- The purpose of the network connections to `203.0.113.45`.
- Whether the internal file transfer was followed by external exfiltration.

## 8. Recommended Defensive Response

If this activity were identified in a live environment, the following response actions would be appropriate:

1. **Contain the affected workstation:** Isolate `VAN-FIN-WS-014` from the network while preserving relevant forensic evidence.
2. **Preserve and examine executables:** Collect `ledgerdrop.exe`, `VantaraSync.exe`, and related files for hash analysis and further examination.
3. **Review scheduled task activity:** Preserve the `VantaraUpdateCheck` configuration, determine its purpose, and disable or remove it if confirmed unauthorized.
4. **Investigate network indicators:** Validate the relevance of `lawson-rowe-review.com` and `203.0.113.45` before applying blocks. Review mail logs for other messages or recipients associated with the sender.
5. **Investigate the internal destination:** Examine `review_notes_2026.zip` on `10.81.72.63` and review relevant file access activity and permissions.
6. **Expand the investigation:** Search other endpoints for the same filenames, processes, scheduled task, and network indicators.

These are recommended defensive actions, not actions performed as part of this simulated investigation.

## 9. Conclusion

The investigation reconstructed a sequence of activity spanning email, web, endpoint, and network telemetry.

The strongest evidence concerns the endpoint execution chain and subsequent file handling: `ledgerdrop.exe` executed from the extracted archive directory, scheduled task activity configured `VantaraSync.exe` for recurring execution, and the sync client subsequently launched PowerShell to create `review_notes_2026.zip`. Suricata then recorded a successful SMB2 WRITE involving the same archive on an internal file server.

The investigation demonstrates the use of Splunk to discover relevant events, correlate independent log sources, analyze process ancestry, reconstruct an incident timeline, and document findings with appropriate confidence and limitations.

**Project attribution:** This is an independent analysis of a simulated investigation based on a TryHackMe exercise. Vantara Financial Group and the associated incident scenario are fictional.
