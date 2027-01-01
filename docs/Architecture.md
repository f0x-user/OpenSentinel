# Architecture

Describes the structure of OpenSentinel 1.0.0. The `README.md` files under `src/` describe each component in detail.
Limits are listed in [Limitations.md](Limitations.md).

## 1. Overview

```mermaid
flowchart LR
  subgraph K[Windows]
    E1[ETW providers]
    E2[Npcap, optional]
  end
  subgraph S[OpenSentinel.Service - LocalSystem]
    C[Collector] --> N[Normalization and process attribution]
    N --> Q[Bounded buffers]
    Q --> A[Analysis]
    Q --> D[Storage]
    A --> D
    D --> P[Pipe server]
  end
  subgraph U[OpenSentinel.UI - normal user rights]
    V[Dashboard, tray, notifications]
  end
  E1 --> C
  E2 --> C
  D --- F[(SQLite and JSONL)]
  P <-->|Named Pipe, local only| V
```

Two processes run with separate rights. Only the service is privileged. The user interface opens neither ETW sessions nor the database. It communicates with the service only through the pipe.

## 2. Components

| Project | Task | May depend on |
|---|---|---|
| `OpenSentinel.Core` | Event model, process identity, configuration, interfaces, pipe messages | – |
| `OpenSentinel.ETW` | Start, stop and monitor ETW sessions; loss counter | Core |
| `OpenSentinel.Process` | Process tree, hash, signature, modules | Core, ETW |
| `OpenSentinel.FileSystem` | File events, resolution of file object → path | Core, ETW |
| `OpenSentinel.Registry` | Registry events | Core, ETW |
| `OpenSentinel.Network` | Connections, DNS, optional packet capture | Core, ETW |
| `OpenSentinel.Analysis` | Correlation, rules, risk levels | Core |
| `OpenSentinel.Storage` | SQLite, JSONL, retention | Core |
| `OpenSentinel.Notifications` | Preparation and display of alerts | Core |
| `OpenSentinel.Service` | Host, connects all service components | all except UI, Notifications |
| `OpenSentinel.UI` | WPF, tray | Core, Notifications |

## 3. ETW sessions

Seven persistent named sessions and one short session at startup, so that a flood of file events does not crowd out process or network events:

| Session | Source | Purpose |
|---|---|---|
| `OpenSentinel-System` | System Trace Provider (`Process`) as a private system session | Command line |
| `OpenSentinel-Core` | `Microsoft-Windows-Kernel-Process` | Processes |
| `OpenSentinel-Network` | `Microsoft-Windows-Kernel-Network`, `-DNS-Client` | Connections, bytes, DNS |
| `OpenSentinel-Volume` | `Microsoft-Windows-Kernel-File` | Files |
| `OpenSentinel-Registry` | System Trace Provider (`Registry`) as a private system session | Registry |
| `OpenSentinel-Modules` | `Microsoft-Windows-Kernel-Process`, event 5, keyword 0x40 | loaded libraries, only when analysis is enabled |
| `OpenSentinel-Wmi` | `Microsoft-Windows-WMI-Activity`, event 11 | local WMI queries for computer data, only when analysis is enabled; only class name, PID, start time and time are passed on |
| `OpenSentinel-Inventory` | System Trace Provider, twice briefly at each start (about 0.5 s) | names of files and keys that are already open |

- Windows allows at most 8 system sessions, two of which are reserved. OpenSentinel permanently uses two, briefly three at startup, and reports clearly when none is free.
- The shared `NT Kernel Logger` is not used, because it can disturb other tools.
- After a crash, sessions can keep running. At startup, the service takes over or ends only sessions with its own names.
- `EventsLost` is read continuously. Losses appear as a separate event "Monitoring gap" and lower the confidence of affected assessments.

## 4. Process identity

A PID alone is not unique: in a test, PIDs were reassigned after only 0.2 s. Internal key: **PID + creation time** (resolution 100 ns). A boot identifier is not needed, because the time is absolute.
`ProcessSequenceNumber` and `ParentProcessSequenceNumber` from the start event (from version 3) are also stored and are preferred for parent attribution.

Procedure:
1. Start the sessions, then request the list of running processes through `CaptureState` (event 15) and merge it with the key. This order avoids a gap.
2. The start event creates the process. The command line comes from the system session and is matched via PID and time (tolerance 50 ms, measured difference at most 0.053 ms).
3. The start event is read with a dedicated reader, because TraceEvent 4.0.2 drops all fields after `MandatoryLabel`, including the path.
4. SHA-256 and signature are determined asynchronously. The hash is recalculated every time. The signature result is cached per path and hash.
5. Ended processes stay in memory for 5 minutes, so late events can still be attributed.

### Files and registry

- File and registry events give paths only when a file or key is opened or created. Later accesses are matched via object addresses. For objects that were already open, `OpenSentinel-Inventory` supplies the names.
- If Windows writes on behalf of a program (PID 4, for example when copying), the process that opened the file is counted with quality `inferred`. Cache writes are not counted twice.
- Event 30 (`CreateNewFile`) is not evaluated. It repeats event 12, but without its own result.
- Deletion on close (`DELETE_ON_CLOSE`) has no deletion event of its own. It is counted when the last handle closes (event 13).

### Network

- **Connections:** The process ID comes from the event payload, not from the header. Traffic is combined per process, protocol and endpoint pair into one connection with byte counts. Connections opened before the service started appear without a start time.
- **DNS:** Events 3018 and 3020 of the Windows DNS service are evaluated. They name the requesting process. They count only if the event header carries the process ID of this service. Others are discarded and reported as the gap `UntrustedEvents`.
- **Host name of a connection:** Derived from the DNS responses to the same process.
- **Packet capture:** Off by default. Npcap reads at most 2048 bytes per packet without promiscuous mode. The result is header data, the first DNS question and the unencrypted details of the TLS ClientHello. The raw data is discarded afterwards.
- **Flows** count every packet read per minute per endpoint pair. At most 2000 packets per second are stored individually. In addition, packets with DNS or TLS names are stored under their own limit of the same size.
- **Attribution:** Packets carry no process ID. They are linked to connections when read, using protocol, endpoints and time, and are always `inferred`.

## 5. Event model

Common fields: time (UTC), process key, category, action, target, result, byte count (if known), source and **attribution quality** (`exact`, `inferred`, `unknown`).

File access is divided into three levels: *opened*, *read request observed*, *bytes requested*. The system does not claim "content read".

Analysis statements are labeled separately as observation, inference and hypothesis.

## 6. Data flow and load

- ETW callbacks only convert events and write them to a bounded `Channel<T>`. Hash, signature and database work runs outside the callbacks.
- The service runs one priority level above normal, so processing keeps up even when the cores are busy. It waits 3 s for late process starts, but not when the buffer is very full.
- Event times follow the system clock (`EventClock`), even when the clock is changed.
- Accesses are combined per process, path and minute before they are stored.
- **Stored individually** are all changes and denied accesses, every opening or reading of credentials, the opening and reading of other files outside the Windows and program folders, and the reading of monitored registry areas. Everything else, and the service's own accesses, appear in one summary line per process and minute.
- When the buffer is full, file and registry read events are dropped first, process and network events last. Every drop is counted and shown.
- The TraceEvent documentation cites about 10,000 events/s as the threshold for noticeable load (about 5%). Measured values are in [Limitations.md](Limitations.md#5-tested-in-practice).

## 7. Storage

- `%ProgramData%\OpenSentinel\`, access only for SYSTEM and administrators.
- SQLite (schema 9) in WAL mode with exactly one writer. Tables for processes, events, connections, alerts and the configuration log.
- **Size limit:** `MaxTotalSizeMB` applies to the database, `-wal`, `-shm` and archives together. When space runs short, the oldest events and ended processes move into archives and disappear from the database. Freed space is reused and returned when needed.
- **Archives:** `archive-YYYY-MM-DD-NNNNNN.jsonl.gz`, one UTC day per file, together at most a quarter of the limit. Above that, the oldest file is deleted. Packets are not archived; they are deleted instead. At the size limit, however, they are deleted only once they exceed a tenth of the limit.
- **Notes:** Evicted and deleted data appears in the timeline as a monitoring gap, with count and time span.
- Alerts (`alerts`) and baseline (`baseline`) are in their own tables from schema 4, separate from normal events, so cleanup does not delete them. Alerts have their own limits (section 10).
- Cleanup runs after every save, through the same writer, in short steps with a time limit. This way no open transaction is affected and monitoring does not stall.
- **Faults:** `StoreOpener` opens the store and replaces a damaged database. When the disk is full, the service holds data back, up to 20,000 processes and 100,000 activities. What is dropped beyond that is recorded afterwards as a gap. A lock file allows only one service per data folder.

## 8. Security and privacy

- **Pipe:** Local only, size limit per message, fixed set of checked requests, no TCP port. Concept and residual risks in [SecurityModel.md](SecurityModel.md#pipe-between-service-and-user-interface).
- **Authorization by user SID,** not by the Administrators group. In a non-elevated interface, this group is active only for denying access (confirmed on the development system). The authorized user is set during installation.
- **Authenticity:** The interface checks that the pipe belongs to the service, so no other process can impersonate it.
- **Registry contents:** The source delivers no value data. Only keys, value names and the type of access are stored.
- **Command lines** can contain passwords or tokens. Known patterns are redacted before storage. This is not a complete guarantee.
- **No content:** File contents and packet payloads are not stored.
- **No network activity:** No code opens outbound connections. The signature check must run without online revocation checks, otherwise Windows would fetch revocation lists. Consequence: revoked certificates are not reliably detected.
- **Observe only:** No process termination, no file or firewall changes.

## 9. Service and user interface

- The interface asks, the service answers. The service never sends anything on its own. Every 3 s the interface queries the status. The status contains an identifier of the alert state. The interface loads alerts only when that state changes.
- `RequestHandler` reads through its own read-only database connection (`HistoryReader`) with a 5 s time limit. Acknowledgements go to the processing loop, so there remains a single writer.
- The timeline contains processes, files, registry, connections, DNS, alerts, gaps and changed settings, at most 1000 entries per query. Summary lines appear only for processes.
- Alerts reach the interface only from the database. A notification without a stored alert therefore does not exist.
- **Notification level:** Set only in the interface settings. It determines which alerts the interface reports. The service does not know it.
- **Language:** The service stores and sends identifiers with values (`LocalText`). Only the display turns them into German or English text. The language can be switched without a restart.
- **Designs:** "Modern" (default) and "Classic" use the same view models and texts, but have their own views and colors.
- **Export:** It does not go through the pipe. The interface starts the service's `export` command with administrator rights. Windows asks each time.

## 10. Behavior analysis

The analysis (`OpenSentinel.Analysis`) groups observations into **operations** and rates them. It runs in the service behind its own error boundary (`AnalysisPipeline`). An error creates a gap. The analysis state is rebuilt at most once per minute.

**Operation:** A process tree, linked with other trees when one process writes an archive and another process reads it within 10 minutes. Children of protected or trusted processes do not belong to the tree.

**Computer data:** Detected are reading of targeted registry values, WMI queries of certain classes, and information tools started by the operation (`systeminfo`, `ipconfig`, `whoami`, `net user` and others). They are classified into processor, memory, firmware and hardware, TPM, user accounts, location, network, security status, virtual machine and operating system (`SystemDataClassifier`). Read access by protected programs counts only as started information tools. Written data files outside protected locations are remembered per process, up to a limit.

**Comparison after updates:** For installed and validly signed programs outside `C:\Windows`, the baseline remembers which computer data, targets, credentials and documents they use, and when they were updated. If behavior appears for the first time after an update, it is reported as Low or Medium. Known behavior stays at Information.

**Rating:** Indicators count within a 10-minute window. Facts are remembered for 15 minutes. The points for each indicator are listed below.

| Level | Condition |
|---|---|
| Low | from 30 points and at least one behavior indicator |
| Medium | from 45 points, at least two indicators and one behavior indicator |
| High | from 70 points, one chain and at least two behavior indicators |
| Critical | from 95 points, one chain and at least four behavior indicators |

Without at least one behavior indicator, the level remains Information. Behavior indicators are all except the program indicators "Unknown program", "New program" and "Changed program file".

Limits lower the level:
- Only protected programs: Information.
- Only protected or signed programs: at most Medium. Without credential access, a start from a document application, a Windows name in the wrong place, or a new or changed program: Information.
- Option `ReportSignedSystemProfiling` (default off): For "computer data read", the limit to Information for signed programs does not apply, and the level is at least Low. At most Medium remains. Only protected programs stay at Information.
- Without an unknown program, credential access, a start from a document application and a hidden command: at most Medium.
- An essential step without a reliable attribution to a process, or with a pending program check: at most Medium.
- An essential step without exact attribution, or a gap in the time span: at most High.

**Chains:** data exfiltration (sending after reading), persistence (start from a document, unknown program or hidden command, Windows name in the wrong place or unusual library, then autostart or a security setting), protection turned off (security setting, then sending or autostart), document runs program (start from a document application, then an internet connection).

**Downgrade:** An alert drops only if all programs it is based on are considered trusted and their evidence is still in the window. An indicator added later that does not lie in the same window is added without points, so that nothing is lost.

| Indicator | Points | Trigger (simplified) |
|---|---|---|
| Unknown program | 15 | unsigned, invalidly signed or not verifiable |
| New program | 10 | path and hash first seen within 24 hours, after the learning period has ended |
| Changed program file | 10 | known path, new hash within 24 hours, after the learning period has ended |
| Many personal files read | 20 | 20 different files in 2 minutes |
| Credential access | 30 | browser profiles or Windows vault, by a program they do not belong to |
| Archive after reading | 15 | archive after 5 files read |
| Archive handed to other process | 10 | other process reads the archive within 10 minutes |
| Computer data read | 20 | at least 4 different kinds within 2 minutes in the operation |
| Computer data probably saved to file | 15 | afterwards, at most 5 minutes later, a process of the operation writes a data file or an archive |
| Sending after reading | 30 | at least 1 MiB, or 2 KiB and a quarter of the bytes read, to an internet address |
| Large amount of data sent | 10 | at least 10 MiB sent, more than twice as much as received |
| New destination | 10 | program contacts the destination for the first time (after the learning period) |
| Connection without domain | 10 | connection directly to an address, without host name |
| Many addresses without domain | 15 | 20 addresses without domain within 5 minutes |
| Internet connection after start from document | 25 | connection to the internet from a start from a document application |
| Start from document application | 35 | Office, PDF or mail program starts a tool or unknown program |
| Interpreter from unknown program | 10 | tool started by an unknown program |
| Hidden or encoded command | 10 | `certutil -urlcache`, PowerShell with encoded command, or hidden window and download |
| Name of a Windows component in the wrong place | 30 | e.g. `svchost` outside the Windows folder |
| Unusual library loaded | 15 | library with a system name outside protected folders; for `rundll32` and `regsvr32` also one from a user folder |
| Autostart changed | 20 | autostart entry, service or scheduled task created or changed with a value |
| Security setting changed | 35 | Defender, firewall or sign-in setting changed |

**Output:** Alerts are stored in `alerts` with timeline, limitations and identifier. The event log shows new alerts from Medium upward, and increases. The log texts contain no paths. An alert is temporarily held back until its deadline has passed, and then reported with its current state.

**Storage:** Alerts remain 365 days for levels High and Critical, otherwise `RetentionDays`. There are at most 2000 alerts below High and 5000 from High upward. In addition, a share of the size limit applies (1/20 or 1/5, at least 5 MiB). A timeline is limited to about 64 KiB. Below High, the oldest alerts are removed when the limit is exceeded. From High upward, acknowledged alerts go first. Open alerts first lose only their timeline. They are deleted only above the maximum number, starting with the program that has the most. Both cases are recorded as gaps.
