# Operator runbooks (seed copies)

Exported source for operator runbooks that are loaded into the engine's
`runbook_library` KV namespace at runtime, kept here so a deployment is reproducible.
These are **not** the built-in library runbooks in `backend/app/runbooks/library/`,
which ship as package data and load automatically. Importing a file here creates a
draft that still goes through submit, trial and publish.

## Files

- `zerologon_netlogon.md` - Zerologon (Netlogon elevation, CVE-2020-1472) investigation.
  Decides an anonymous machine-account password reset (event 4742 with subject
  `ANONYMOUS LOGON` or SID `S-1-5-7`) as a true positive that escalates, with a domain
  controller's own account treated as full-domain compromise, and routes Netlogon
  vulnerable-connection audit events (5827/5828/5829) with no anonymous reset to a human
  to identify the source. Advisory only; no containment is executed.

## Apply

Import through the runbook API, then submit and publish:

```sh
curl -s -X POST "$API/api/runbooks/import" -H 'Content-Type: application/json' \
  --data "$(python3 -c 'import json; print(json.dumps({"source": open("deploy/runbooks/zerologon_netlogon.md").read()}))')"
```

Pairs with the detection rule `deploy/detections/ad-zerologon-01.ndjson`: the rule id in
the runbook's `applies_when` (`AD-ZEROLOGON-01`) must match the imported rule's name so
the engine folds that rule's alerts to this runbook.
