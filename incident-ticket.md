# Incident ticket — Repeated failed Windows logons

| Field | Value |
|---|---|
| Date | 3 December 2026 |
| Environment | Personal Windows 11 lab, local account `soclab` |
| Data source | Windows Security events exported to CSV and imported into Splunk Enterprise |
| Detection | At least three failed logons for one account on one computer within five minutes |
| Disposition | Closed as authorized lab activity |

## Evidence timeline

All times are IST (UTC+05:30). Each record below has logon type 2 (interactive).

| Time | Event ID | Record ID | Observation |
|---|---:|---:|---|
| 18:00:12.884 | 4625 | 4438243 | Earlier failure outside the detection window |
| 18:06:48.091 | 4625 | 4438277 | First failure in the cluster |
| 18:07:07.326 | 4625 | 4438280 | Second failure |
| 18:07:28.536 | 4625 | 4438282 | Third failure reached the threshold |
| 18:09:57.560 | 4624 | 4438291 | Successful interactive logon for the same account |

## Analyst decision

Windows record `4438282` identified `soclab` as the target account, recorded the wrong-password substatus `0xC000006A`, and showed the loopback source address `::1`. In Splunk, the three failures fell within 40.445 seconds. Record `4438291` showed success 149.024 seconds after the last failure. I closed the ticket because the host, account, timing and outcomes matched the manual test I performed. In a live case, I would verify the activity with the account owner before making that decision.
