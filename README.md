# Windows login investigation with Splunk

Three failed interactive logons for `soclab` occurred on one Windows 11 laptop within 40.445 seconds. A successful logon followed 149.024 seconds after the third failure. I matched the Splunk results to the Windows Security records and to the login attempts I performed on my test account.

![Splunk timeline showing five successes and four failures for soclab](evidence/login-timeline.webp)

## How I investigated

1. I checked that Windows audited both successful and failed logons. I used a local test account to generate the events.
2. I collected nine Security records with PowerShell, exported them to CSV, then manually uploaded the file to the Splunk Enterprise `main` index. I verified the count and checked Splunk's event timestamp against Windows record `4438282`.
3. I searched for three failures on the same host and account within a rolling five-minute window. I reviewed both failures and successes in a separate timeline, then documented my decision in the [incident ticket](incident-ticket.md).

## Run the detection

The lab used a manual SPL search. Each row below the search threshold is filtered out. A result identifies the event that reaches or exceeds the threshold.

```spl
index=main source="*soc-login-lab.csv" event_id=4625
| sort 0 _time
| streamstats time_window=5m count AS failures_5m BY computer target_user
| where failures_5m >= 3
| table _time target_user record_id failures_5m
```

Expected result for one copy of the lab data: record `4438282`, count `3`. The failure at 18:00:12.884 falls outside the five-minute window ending at 18:07:28.536.

## Review the timeline

```spl
index=main source="*soc-login-lab.csv" target_user="soclab"
| sort 0 _time
| eval outcome=case(event_id=4625,"Failed",event_id=4624,"Success")
| table _time target_user logon_type outcome record_id
```

## Replay the searches

The included [replay CSV](replay/soc-login-lab.csv) reconstructs the nine observed rows from the lab evidence. It uses the host alias `LAB-PC` and includes the six fields needed to repeat the searches. The original Windows export also contained source address and substatus fields.

In a separate practice index, upload the replay CSV once with source type `csv`. Select `event_time` as the timestamp field, use the index name in place of `main` in each search, and set the time picker to **All time**. Check that record `4438282` has an event time corresponding to 18:07:28.536 IST on 3 December 2026. The timeline should return nine records.
