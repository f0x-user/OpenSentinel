# Threat model

Implementation status of the measures: [SecurityModel.md](SecurityModel.md).

## What needs protection

- The collected data: file paths, command lines, DNS names and connections add up to a precise usage profile.
- The rights of the service.
- The reliability of the alerts.

## Attackers

| Attacker | In scope? |
|---|---|
| Program with normal user rights | yes |
| Another user of the same PC | yes |
| Manipulated package or CI step | yes, as far as it can be verified |
| Program with administrator rights | no, it can stop the service; it is made visible where possible |
| Kernel driver, rootkit, physical access | no |

## Threats

| No. | Threat | Measure |
|---|---|---|
| T1 | User program reads the database | access rights on the data folder |
| T2 | User program queries data through the pipe | access list and comparison of the user SID, no remote clients. **Residual risk:** Programs under the same account cannot be reliably excluded this way |
| T3 | Another process poses as the service | name under a prefix that only administrators can occupy; user interface checks the pipe owner |
| T4 | Crafted pipe message attacks the service | fixed message types, size limit before memory is reserved, strict checks, search text only as parameter |
| T5 | Exchange of program or configuration files | protected installation folder |
| T6 | Pre-created data folder or link redirects write access | check owner and rights at startup, reject links |
| T7 | Flood of events hides an activity | separate sessions, loss counter, "Monitoring gap" message |
| T8 | Misleading names or paths, including with control characters | show hash and signature, clean up texts before display |
| T9 | Secrets in command lines reach the database | redaction, short retention |
| T10 | Compromised dependency | few packages, fixed versions, vulnerability check |
| T11 | Program forges DNS events to incriminate others | only events of the Windows DNS service count; others are reported as a gap |
| T12 | Crafted network packet attacks the service | capture off by default, own reader with fixed limits, errors caught per packet. **Residual risk:** bugs in Npcap itself |
| T13 | Substituted `wpcap.dll` runs with the service's rights | load only with an absolute path from `System32\Npcap` |
| T14 | Packet flood hides individual packets | flows count everything; own limit for packets with DNS or TLS names |
| T15 | A sequence is split across several programs or stretched over a long time so that no chain forms | operations via parent-child relationship and archive handover; renamed tools detected via the version resource. **Residual risk:** archive handovers over more than 10 minutes |
| T16 | Many alerts push out older ones or flood the log | upper limits per level, gap entry on deletion, messages per alert throttled. From High upward, acknowledged alerts give way before open ones, and the program with the most first. **Residual risk:** with changing program paths, older alerts can disappear |
| T17 | A trusted program is started along or waited for in order to lower an alert | downgrade only if all involved programs are trusted and the evidence is still present |
| T18 | A checksum exception silently extends the assessment | only complete SHA-256 values; exceptions are counted in the log at startup. **Residual risk:** the user enters the value of a harmful program |
| T19 | Names or paths deceive or reach the log | log without paths, destinations and program names; control characters in alert texts replaced |
| T20 | A crafted command line lets pattern matching run too long | time limit per evaluation; analysis restarts after a failure and records a gap |
| T21 | Very large process trees slow down monitoring | limits of 5000 processes per operation and 20,000 per analysis; evaluation pauses for ten times its duration |
| T22 | Program occupies all connections, sends expensive queries or disconnects immediately to lock out the user interface | time limits, at most 4 connections, cancellation of long queries, replacement of individual instances; monitoring runs independently of this. **Residual risk:** programs under the user account can hinder the user interface |
| T23 | Program acknowledges alerts so that they go unnoticed | acknowledging deletes nothing, applies only up to the level seen, and is recorded in the event log (1604). **Residual risk:** the alert counts as seen even if the user does not know it |
| T24 | Flood of acknowledgements or false messages fills the log or holds up monitoring | at most 5 acknowledgements per cycle, each logged only once, rejections at most once per minute |
| T25 | A program generates masses of events so that its traces are deleted because of the size limit | evicted data goes first into the compressed archive; every loss is shown with its time span in the timeline; open alerts from High upward remain. **Residual risk:** with a very long flood, the oldest archives are also deleted |
| T26 | A program loads all cores so that events are lost | service one priority level above normal; losses are recorded as a gap. **Residual risk:** programs can raise their own priority just as well |
| T27 | Clock is set back so that storage or analysis stalls | deadlines count as reached even after a clock jump; event times follow the system clock. Only administrators and Windows services can set the clock |
| T28 | An update adds spying to an installed program | comparison with the behavior before the update, reported from Medium. **Residual risk:** if the program spies from the start, waits more than 30 days, or uses only targets and indicators that are already known, it stays at Low or Information |
| T29 | Many low alerts push out important ones, a flood of new targets pushes out the history | own upper limits per level, Information only once per program, own quota for remembered indicators |
| T30 | A program lowers the user interface's notification level | affects only notices; detection and storage do not know the level, and the interface shows the number of unreported alerts. **Residual risk:** notices can be suppressed this way |
| T31 | A program of the user retrieves the entire usage profile through the export | export only with administrator rights, Windows asks for each export; no data request through the pipe. **Residual risk:** the finished file can be read by any program of the user |
| T32 | The export with administrator rights is redirected to an unintended target | only new files on local drives, no links in the path, never overwrite |
| T34 | The service program is replaced before the user interface starts it for export with administrator rights | path only via the checked pipe, only `OpenSentinel.Service.exe` on local drives. The installer places it in `C:\Program Files`, where normal users cannot change anything. **Residual risk:** whoever starts the service itself from another folder does not have this protection |
| T33 | A program name fakes an alert text | details from other programs are only values, never identifier or template |
