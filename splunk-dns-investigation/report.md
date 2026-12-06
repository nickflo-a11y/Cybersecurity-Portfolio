# SOC Incident Report: DNS Traffic Anomaly Investigation

**Case type:** DNS activity review / potential network discovery  
**Platform:** Splunk Cloud  
**Dataset:** Zeek DNS sample logs — MACCDC 2012  
**Analysis date:** December 6, 2026  
**Disposition:** Escalate for validation; compromise not confirmed  
**Primary initial review target:** `10.10.117.210`

---

## 1. Executive summary

A review of 422,130 DNS log events identified a high-volume source, `10.10.117.210`, with 75,943 events. The next-highest source, `192.168.202.93`, generated 25,934 events. Additional analysis identified repeated wildcard/null-byte query traffic over UDP/137 from two IPv6 sources, as well as DNS service fingerprinting through `version.bind` TXT queries over TCP/53.

The UDP/137 activity is consistent with a possible NetBIOS Name Service (NBNS) node-status discovery pattern, but the available Zeek DNS-oriented fields do not conclusively establish the underlying protocol interpretation. The `version.bind` responses disclosed the strings `Microsoft` and `9.7.3`, demonstrating service-identifying information disclosure; the exact product associated with `9.7.3` was not verified.

The findings justify follow-up with packet captures, network/device inventory, and endpoint telemetry. The dataset does **not** establish successful compromise, malware execution, DNS tunneling, data exfiltration, or exploitation.

## 2. Scope and environment

- SIEM: Splunk Cloud
- Index: `main`
- Sourcetype: `DNS Sample Logs`
- Dataset: Zeek DNS logs from the MACCDC 2012 sample
- Total events reviewed: 422,130
- Initial investigation target: `10.10.117.210`
- Additional investigation sources:
  - `2001:dbb:c18:202:20c:29ff:fe41:4be7`
  - `2001:dbb:c18:202:20c:29ff:fe93:571e`

The dataset was downloaded from [SecRepo](https://www.secrepo.com/maccdc2012/dns.log.gz), extracted, and uploaded to Splunk Cloud.

### Timestamp handling

The original Zeek timestamps are from March 2012. Splunk's `_time` in this lab represents ingestion time. The analysis therefore extracts the original timestamp into `zeek_ts` and converts it to `event_time` for historical timeline analysis. This distinction is important when interpreting event chronology.

## 3. Initial source-volume analysis

The dataset contained 422,130 events. The leading source IPs included:

| Source IP | Event count |
|---|---:|
| `10.10.117.210` | 75,943 |
| `192.168.202.93` | 25,934 |

The primary target generated substantially more DNS activity than the second-highest source. This made it a reasonable candidate for prioritization, but event volume alone is not proof of malicious behavior.

Frequently observed query destinations/domains included services associated with Microsoft, Google, Apple, Norton, and Symantec. A records were the dominant query type in the broad dataset. TXT queries included `time.apple.com` (2,084 requests) and `current.cvd.clamav.net` (36 requests). TXT activity by itself is not evidence of DNS tunneling.

**Assessment:** The volume anomaly warranted triage and contextual review. The observed domain and query-type mix did not, by itself, demonstrate malicious DNS behavior.

## 4. Repeated wildcard/null-byte traffic over UDP/137

Two IPv6 sources generated repeated requests with the same query string:

```
*\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00
```

The Zeek-parsed fields consistently showed:
- Transport: UDP
- Destination port: 137
- Query type numeric value: 33
- Zeek query type name: `SRV`
- Query class: 1 (`C_INTERNET`)
- Transaction ID: 4919

| Source | Requests | Unique destinations |
|---|---:|---:|
| `2001:dbb:c18:202:20c:29ff:fe41:4be7` | 1,369 | 4 |
| `2001:dbb:c18:202:20c:29ff:fe93:571e` | 1,233 | 12 |

The combination of UDP/137, a wildcard query, and embedded null bytes is consistent with an NBNS node-status query pattern. However, the Zeek DNS-oriented interpretation labels the query type as SRV (numeric 33 in DNS). Numeric type 33 has a different meaning in NBNS (NBSTAT). Without packet-level validation, the protocol interpretation must remain qualified.

### Destination observations

For source `2001:dbb:c18:202:20c:29ff:fe41:4be7`, the two dominant destinations were:
- `2001:dbb:c18:555::25`: 681 requests
- `2001:dbb:c18:555:f8d9:a1ea:b86e:10ad`: 680 requests

For source `2001:dbb:c18:202:20c:29ff:fe93:571e`, activity was distributed across 12 destinations. Its leading destinations included:
- `2001:dbb:c18:655:391c:d28f:fa5d:495`: 146 requests
- `2001:dbb:c18:855:5894:e447:d5c5:3d0c`: 143 requests
- `2001:dbb:c18:555::25`: 141 requests
- `2001:dbb:c18:555:f8d9:a1ea:b86e:10ad`: 137 requests
- `2001:dbb:c18:855::25`: 134 requests
- `2001:dbb:c18:755:f80b:a003:fa7a:9852`: 131 requests
- `2001:dbb:c18:755::25`: 130 requests

Both sources contacted the same two `...:555...` destinations. Across both sources, those destinations received 822 and 817 requests respectively. The sources were active on different dates, not simultaneously: the second source was observed on March 16, 2012, and the first on March 17, 2012. This overlap in destination set and query pattern is noteworthy, but does not establish a shared operator or coordinated activity.

### Timing characteristics

| Source | First observed | Last observed | Active minutes | Busiest minute | Average events per active minute |
|---|---|---|---:|---:|---:|
| `...:fe41:4be7` | 2012-03-17 15:16:43 | 2012-03-17 15:37:13 | 17 | 145 | 80.53 |
| `...:fe93:571e` | 2012-03-16 18:54:38 | 2012-03-16 20:44:22 | 76 | 36 | 16.22 |

The first source's activity was more concentrated and bursty. The second source's activity was spread across a longer period.

For the first source, the two principal destinations received 681 and 680 requests, with average per-destination request intervals of approximately 1.81 seconds. The shortest recorded interval was 0 seconds and the longest gaps were approximately 218 seconds. A zero-second interval can result from timestamp precision or multiple events sharing the same timestamp; it should not be interpreted as proof of exact simultaneity.

For the second source, average intervals across its principal destinations were approximately 35.6–76.6 seconds, with longer gaps between some requests. These are per-destination interval averages, not the overall spacing between every event from the source.

### Response-field limitation

For the UDP/137 events reviewed, the recorded `answers`, `rcode`, and `rcode_name` fields were hyphens. This indicates that response information was not recorded in those event fields. It does **not** prove that no response occurred on the network.

## 5. TCP/53 and DNS service fingerprinting

Both IPv6 sources also queried `version.bind` over TCP/53 using:
- Query class 3 (`C_CHAOS`)
- Query type 16 (`TXT`)

The exact `version.bind` query aggregation identified 17 requests across 11 unique destinations:
- Source `...:fe41:4be7`: 6 requests to 2 destinations
- Source `...:fe93:571e`: 11 requests to 11 destinations

All 17 recorded responses had `rcode=0` (`NOERROR`). The response strings were:
- `Microsoft`: 14 responses
- `9.7.3`: 3 responses

The first source received `Microsoft` in all six responses. The second source received eight `Microsoft` responses and three `9.7.3` responses. The three `9.7.3` responses came from:
- `2001:dbb:c18:655:20c:29ff:fe1f:96f2`
- `2001:dbb:c18:655:20c:29ff:fe28:6955`
- `2001:dbb:c18:655:20c:29ff:fe47:e982`

The two destinations queried by both sources were:
- `2001:dbb:c18:555::25` — `Microsoft`
- `2001:dbb:c18:555:f8d9:a1ea:b86e:10ad` — `Microsoft`

Each shared destination received four `version.bind` requests in total, from both sources.

The `version.bind` query is commonly used to request DNS server implementation/version information. The returned strings show that service-identifying information was exposed. The value `9.7.3` is version-like, but this investigation did not verify which software product it identifies. The responses do not, by themselves, prove that the services were vulnerable or that the queries were malicious.

## 6. Outstanding TCP/53 reconciliation

A separate transport/port aggregation reported:
- Source `...:fe41:4be7`: 10 TCP/53 events
- Source `...:fe93:571e`: 31 TCP/53 events
- Combined: 41 TCP/53 events

The exact `version.bind` query aggregation accounted for only 17 requests. Therefore, 24 TCP/53 events remain unexplained by the `version.bind` count.

This discrepancy must be resolved before concluding that all TCP/53 activity was service fingerprinting. The remaining events may involve other query names, parsing/extraction differences, or differences in search scope. The `dns-fingerprinting.spl` file includes validation searches to identify the other TCP/53 queries and compare the counts.

## 7. Interpretation and confidence

| Observation | Interpretation | Confidence / limitation |
|---|---|---|
| `10.10.117.210` generated 75,943 DNS events | High-volume source merits prioritization | High confidence in count; benign/malicious context not established |
| Two IPv6 sources repeated identical wildcard/null-byte queries over UDP/137 | Consistent with possible NBNS node-status discovery | Pattern observed; packet-level protocol validation required |
| Both IPv6 sources contacted two shared destinations on separate days | Shared destination pattern merits correlation | Does not establish common operator or coordination |
| `version.bind` returned `Microsoft` and `9.7.3` | DNS service fingerprinting / information disclosure | Responses observed; exact product for `9.7.3` unverified |
| UDP/137 response fields were hyphens | Zeek event records lack response details | Does not prove no network response |
| TCP/53 aggregate is 41 while `version.bind` count is 17 | 24 events require reconciliation | Outstanding evidence gap |

## 8. Recommended follow-up

1. Obtain packet captures or other packet-level evidence for UDP/137 to confirm whether the traffic is NBNS and validate the query encoding.
2. Identify the two IPv6 source devices through DHCP, asset inventory, neighbor discovery, and network management records.
3. Review the destinations and their roles, including whether they are expected DNS/NBNS infrastructure or ordinary endpoints.
4. Correlate the activity with endpoint telemetry, authentication events, DHCP leases, firewall logs, and network discovery tooling.
5. Enumerate all TCP/53 query names for the two sources and reconcile the 24-event difference.
6. Determine whether the `version.bind` responses are expected configuration behavior and whether version disclosure is restricted by policy.
7. Preserve the original logs, extraction SPL, query results, and any packet captures used for validation.

## 9. Conclusion

The investigation identified an unusually high-volume DNS source and a separate pattern of repeated wildcard/null-byte UDP/137 requests from two IPv6 sources. The activity is consistent with possible network name-service discovery and includes DNS service fingerprinting through `version.bind` queries. However, the evidence is insufficient to confirm malicious intent or compromise.

The appropriate disposition is **escalate for validation**. Packet-level protocol confirmation, device identification, endpoint correlation, and reconciliation of the TCP/53 event-count discrepancy are required before assigning a definitive incident classification.

## 10. Skills demonstrated

- Splunk Cloud data ingestion and search
- SPL field extraction with `rex`
- Event volume and source-IP analysis
- DNS query and destination aggregation
- IPv6 traffic investigation
- UDP/137 and possible NBNS pattern analysis
- Timeline reconstruction using original Zeek timestamps
- Request interval and burst analysis
- DNS service fingerprinting review
- Evidence qualification, gap identification, and SOC-style reporting

---

## Appendix A — SPL searches

The reusable searches are maintained as separate files in the [spl](spl/) directory. Start with [field-extraction.spl](spl/field-extraction.spl), then use the focused searches in [source-analysis.spl](spl/source-analysis.spl), [nbns-investigation.spl](spl/nbns-investigation.spl), and [dns-fingerprinting.spl](spl/dns-fingerprinting.spl).

**Note:** These searches were prepared from the fields and results documented during this lab. Confirm field extraction and event counts against the current Splunk index before reusing them in another environment.
