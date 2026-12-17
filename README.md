# The Finance Trail — Multi-Source Splunk Investigation

A simulated SOC investigation using Splunk Enterprise to correlate email, web, Windows endpoint and network telemetry, reconstruct suspected compromise activity, and document evidence-based findings.

The investigation examines suspicious activity affecting a fictional financial organisation, Vantara Financial Group. It demonstrates a multi-source approach to security monitoring and incident investigation, including event correlation, timeline reconstruction, confidence-rated findings, MITRE ATT&CK mapping and incident response recommendations.

## Investigation Objectives

- Reconstruct the sequence of events leading to the suspected compromise.
- Identify the affected user and workstation.
- Investigate the relationship between the suspicious email, external website, and downloaded file.
- Analyze process execution and potential persistence mechanisms.
- Investigate outbound network activity and possible command-and-control communication.
- Determine whether files were staged and transferred to an internal file server.
- Document findings, supporting evidence, and investigative limitations.

## Tools and Data Sources

**Primary tool:** Splunk Enterprise

**Data sources:**

- **Sysmon** — Process creation, file activity, and registry events.
- **Windows Security Logs** — Authentication, process-related, and other security events.
- **Postfix** — Email activity and message delivery.
- **Nginx** — Web access activity.
- **Suricata** — Network traffic analysis and SMB-related activity.
- **Windows Filtering Platform (WFP)** — Permitted network connection events.

## Key Investigation Areas

- Email and web activity correlation.
- Endpoint process execution and parent-child relationships.
- Scheduled task creation and registry activity.
- Network connection analysis.
- File staging and SMB transfer investigation.
- Timeline reconstruction across multiple telemetry sources.

## Project Deliverables

- [**Full Investigation Report**](https://github.com/mwaithakake/the-finance-trail/blob/main/reports/incident-investigation-report.md) — Documents the investigation methodology, reconstructed timeline, evidence analysis, confidence-rated findings, limitations, and incident response recommendations.
- [**Supporting Evidence**](https://github.com/mwaithakake/the-finance-trail/tree/main/evidence) — Investigation screenshots and supporting evidence used throughout the report.

## Skills Demonstrated

- SIEM investigation using Splunk and SPL.
- Windows endpoint investigation.
- Log analysis and event correlation.
- Network traffic analysis.
- Incident timeline reconstruction.
- Evidence-based technical documentation.
- Incident assessment and reporting.

## Disclaimer

This project was conducted in a simulated lab environment for educational and portfolio purposes. Vantara Financial Group is fictional, and the investigation does not represent a real-world security incident.
