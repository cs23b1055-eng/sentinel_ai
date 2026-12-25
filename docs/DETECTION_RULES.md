# Detection rules

Windows use event time. A repeat firing for the same rule and key inside the window updates the
open alert instead of creating another.

| Id | Detection | Key | Default | Base | ATT&CK |
|---|---|---|---|---|---|
| R001 | failed logins for one account | user | 5 in 300 s | 35 | T1110.001 |
| R002 | brute force from one source | source IP | 10 in 120 s | 55 | T1110 |
| R003 | high login frequency | user | 20 in 600 s | 30 | T1078 |
| R004 | success after repeated failures | source IP | 5 failures in 600 s | 65 | T1078 |
| R005 | login outside working hours | user@host | 07:00-20:00 local | 25 | T1078 |
| R006 | listed IP address | address | any match | 45 | - |
| R007 | repeated access denied | user or source | 8 in 300 s | 35 | T1083 |
| R008 | connection frequency | source IP | 50 in 60 s | 35 | T1046 |
| R009 | risky command line | host, user, pattern | any match | 55 | T1059 |
| R010 | listed domain or hash | value, source | any match | 55 | T1071 |
| ML001 | anomaly model | source, hour | see below | <=59 | - |

Configure them on the Threat Detection page or with a JSON file like
`config/detection_rules/default.json`. R009 patterns: download piped to a shell, `/dev/tcp`,
netcat `-e`, base64 piped to a shell, encoded PowerShell, reading `/etc/shadow`, history removal.

## Risk score
`base + min(15, 5*log2(count/threshold)) + min(10, 5*(hosts-1)) + indicator_confidence/5
+ min(10, 5*other_rules_on_source_last_hour) + 5 if the source had older alerts`, clamped to 0-100.
An alert's score never decreases. Bands: <20 Informational, <40 Low, <60 Medium, <80 High,
otherwise Critical.

**Limitations.** The weights are judgement calls, not calibrated probabilities. Asset criticality
is not modelled. Attackers who stay under thresholds or spread across many addresses will not
trigger the frequency rules. Command patterns are easy to evade.

## Anomaly model
One row per source (address, else user, else host) per hour, with: failed_logins,
successful_logins, events, distinct_users, distinct_dst_ports, connections, access_denied,
process_starts, off_hours_fraction. Counts are log-scaled. An Isolation Forest (100 trees) flags
scores above the training 98th percentile (at least 0.55). A separate check flags any count more
than 3 x its training maximum + 5, because trees cannot extrapolate. Events behind alerts are
excluded from training unless the alert was marked false positive.

**Other analyses.** *Cluster sources* runs K-means on the same features. *Decision tree of my
triage* fits a small CART tree with escalated alerts as positives; it summarises past decisions
and is not validated on unseen data.

## Evaluation
`sentinel-cli --db x.db evaluate` trains on synthetic normal traffic and tests a differently
seeded set with three injected attack sources: TP 3, FP 3, TN 57, FN 0; precision 0.50,
recall 1.00, F1 0.67, false-positive rate 0.05. The sample is tiny and the generator is simple:
this shows the pipeline works, not that it is accurate on real traffic.
