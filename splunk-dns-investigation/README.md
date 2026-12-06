# Splunk DNS Log Investigation

A hands-on SOC investigation using Splunk Cloud and Zeek DNS logs from the MACCDC 2012 sample dataset.

## Project overview

This project demonstrates a structured DNS investigation workflow: ingesting and parsing Zeek logs, identifying high-volume sources, investigating unusual UDP/137 traffic, reviewing DNS service fingerprinting, and documenting evidence gaps without overstating conclusions.

## Contents

- [SOC incident report](report.md) — investigation scope, findings, evidence, limitations, and disposition
- [Field extraction](spl/field-extraction.spl) — reusable Zeek DNS field extraction
- [Source analysis](spl/source-analysis.spl) — event volume, source ranking, destinations, and query types
- [UDP/137 investigation](spl/nbns-investigation.spl) — wildcard/null-byte query analysis and timing
- [DNS fingerprinting](spl/dns-fingerprinting.spl) — `version.bind` responses and TCP/53 validation

## Environment and dataset

- SIEM: Splunk Cloud
- Data: Zeek DNS sample logs from MACCDC 2012
- Index: `main`
- Sourcetype: `DNS Sample Logs`
- Dataset source: [SecRepo — MACCDC 2012 DNS log](https://www.secrepo.com/maccdc2012/dns.log.gz)

The original Zeek timestamps are from 2012. In this lab, Splunk's `_time` reflects ingestion time, so the SPL extracts the original timestamp into `zeek_ts` and converts it to `event_time` when timeline analysis is required.

## Investigation Screenshots
The following screenshots provide visual evidence of the searches and findings documented in this investigation.

1. DNS Source IP Analysis: 
![DNS source IPs](spl/screenshots/Splunk DNS source IPs.png)
2. DNS Query Distribution: 
![DNS query distribution](spl/screenshots/Splunk DNS query distribution.png)
3. UDP/137 Activity Timeline: 
![UDP 137 timeline](spl/screenshots/Splunk UDP:137 timeline.png)
4. UDP/137 Destination Breakdown: 
![UDP 137 destinations](spl/screenshots/Splunk UDP:137 destinations.png)
5. Raw Suspicious Events: 
![Raw suspicious events](spl/screenshots/Splunk Raw suspicious events.png)
6. DNS Service Fingerprinting: 
![DNS fingerprinting](spl/screenshots/Splunk DNS fingerprinting.png)
7. DNS Fingerprinting — Additional Evidence: 
![DNS fingerprinting additional evidence](spl/screenshots/Splunk DNS fingerprinting pt.2.png)

## Key outcome

The investigation identified elevated DNS activity, repeated wildcard/null-byte requests over UDP/137 from two IPv6 sources, and successful `version.bind` queries that disclosed DNS service-identifying strings. These observations warrant validation, but the available DNS logs alone do not establish compromise, malware execution, DNS tunneling, or data exfiltration.

See [report.md](report.md) for the full analysis and evidence qualifications.
