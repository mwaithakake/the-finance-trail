# The Finance Trail
### A Multi-Source Incident Response Investigation

## Project Overview

The Finance Trail is a simulated Security Operations Center (SOC) investigation involving suspected compromise at **Vantara Financial Group**, a fictional financial services organization.

The investigation focuses on suspicious activity involving a finance employee's workstation following a legal-review-themed email. Using Splunk, I correlated endpoint, email, web, and network telemetry to reconstruct the activity, establish a timeline, and assess the scope of the incident.

The project demonstrates an evidence-driven approach to incident investigation, with emphasis on correlating multiple log sources, analyzing process execution, identifying suspicious behavior, and documenting findings.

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
- Sysmon — process creation, file activity, and registry events.
- Windows Security Logs — process and network-related events.
- Postfix — email activity.
- Nginx — web access logs.
- Suricata — network traffic and SMB activity.
- Windows Filtering Platform — allowed network connections.

## Key Investigation Areas

- Email and web activity correlation.
- Endpoint process execution and parent-child relationships.
- Scheduled task creation and registry activity.
- Network connection analysis.
- File staging and SMB transfer investigation.
- Timeline reconstruction across multiple telemetry sources.

## Project Deliverables

- **[Full Investigation Report](reports/incident-investigation-report.md)** — Detailed investigation methodology, timeline, evidence analysis, findings, and recommendations.
- **[Evidence](evidence/)** — Supporting Splunk screenshots and investigation evidence.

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
