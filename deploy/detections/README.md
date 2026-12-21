# Detection rules (seed copies)

Kibana detection-engine rules exported as NDJSON, kept here so a deployment is
reproducible. Rules live in Kibana at runtime; this is an export, not the source of
record. Each NDJSON holds the rule line plus Kibana's standard export-metadata line.

## Files

- `ad-zerologon-01.ndjson` - AD-ZEROLOGON-01. Fires on a computer-account change
  (event 4742) whose subject is `ANONYMOUS LOGON` or SID `S-1-5-7` (the Zerologon
  exploit result), or on Netlogon vulnerable-connection audit events 5827/5828/5829.
  Severity critical, risk 99. Index: `logs-system.security-*` and `logs-system.system-*`.
  Triage with the `zerologon_netlogon` runbook.

## Apply

Import into Kibana:

```sh
curl -s -k -u "$ES_USER:$ES_PASS" -X POST "$KBN/api/detection_engine/rules/_import" \
  -H 'kbn-xsrf: true' -F "file=@deploy/detections/ad-zerologon-01.ndjson"
```
