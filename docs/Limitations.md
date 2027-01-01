# Limits and risks

Status: version 1.0.0. OpenSentinel makes activity visible. It cannot guarantee that every attack is detected, and it does not replace antivirus software.

## 1. What the sources provide

| Function | Rating | Limit |
|---|---|---|
| Process start and end | reliable, as long as no events are lost | Processes that ended before the service started are missing |
| Command line | limited | The process may have chosen it misleadingly; for processes already running, it must be determined separately |
| File opened, created, deleted, renamed | largely | Until the inventory is loaded at startup, paths of files that were already open may be missing |
| File read | **limited** | Shows read requests, not proof that the content was used. Accesses through memory mapping do not reliably appear as a read by the process |
| File moved | derived | On the same drive a rename, otherwise copy and delete |
| Registry | largely | Only key, value name and type of access; the source does not provide content, data type or size |
| Scheduled tasks, services | derived | A Windows service often changes something on behalf of another program; the trigger is then not directly visible |
| TCP and UDP connections | largely | Proxy, VPN and local intermediaries hide the real target or trigger |
| Data volumes | limited | Transport-layer payload, not the bytes on the wire |
| DNS names | **limited** | Programs with their own DNS (e.g. DoH in a browser) bypass the Windows client. Several domains can use the same IP |
| Packet capture | optional | Packets carry no PID; attribution via addresses, ports and time |
| TLS | metadata only | Content is encrypted and is not decrypted. The server name is visible only if it is sent unencrypted; not with ECH, and not planned for QUIC |

The connection overview and packet capture are different levels. The first shows *who* talks to *whom*. The second shows individual packets.

## 2. Basic limits

- ETW does not capture every system operation and does not guarantee delivery. Under overload, events are lost.
- ETW delivers in real time with a delay. According to the TraceEvent documentation, the delay is typically about 3 seconds. "Immediate" alerts therefore arrive correspondingly later.
- Software with administrator or kernel rights can end ETW sessions, stop the service or fabricate data. A stopped collector is reported, as far as it still can be.
- Activities before the service starts, for example early in the boot process, are missing.
- Inside a browser, it is not recognizable which website or extension triggered an activity. This also applies to AI services in the browser.
- Activities in WSL 2 or virtual machines are visible only from the outside.

### Process monitoring

- **Redaction:** Only known patterns are redacted. Not detected are, for example, `net user name kennwort`, `curl -u a:b`, `mysql -pGeheim`, encoded commands (`-EncodedCommand`) and values without quotation marks that begin with `-`.
- **Hash and signature** describe the file at the time of the check, shortly after the start. If the file is replaced in between, the result does not match the running program.
- **Cache:** The hash is recalculated at every start. Only the signature result is reused per path and hash. For large programs, this costs more reads. During the check, writing is blocked. Only a file that was already mapped writable beforehand (memory mapping) could still be changed selectively back and forth.
- **Signature:** Checked offline only. Revoked certificates are not detected. "Valid" means a trusted chain, not harmless. A modified Windows file without its own signature appears as "not signed", not as "modified".
- **Unchecked files:** Network paths, paths with links and cloud files that are not present locally are not read, because that could trigger a network connection. For files over 4 GB, a check running past 30 s (longer for large files), or a file held back by another program, the check aborts with a visible error. Files over 64 MB have their own queue. Mass program starts can still delay the check. A full queue is noted in the record.
- **Lost end event:** The process counts as running until the next inventory. Pending file checks are lost when it ends.
- **Data folder:** Owner and link are checked only on the folder itself, not on the parent folders of a self-chosen path. An existing folder that other accounts can access is rejected.

### File and registry monitoring

- **Reading:** Counted are read requests and the bytes delivered. Accesses through memory mapping are missing. A counted read does not prove that the program used the content.
- **Writing through memory-mapped files** does not appear as a write operation. Outside the Windows and program folders, opening the file remains visible. Inside them, it appears only in the summary line. A program can hide changes this way.
- **Attributes:** Changes to attributes and timestamps cannot be distinguished.
- **Copying** appears as reading and creating, not as a separate operation. Hard links count as creating.
- **Attribution:** If Windows works on behalf of a program, the attribution is `inferred`. This also applies to accesses that the kernel still performs in the name of a process shortly after it has ended. If a Windows service changes something for another program, the service is shown.
- **Unknown paths:** In the first seconds after startup, the beginning of a registry key path may be missing. It is then stored as `?`. Whether entries are lost when the inventory is loaded cannot be determined.
- **Summary lines** name no paths. Anyone who only reads and stays within the Windows and program folders is recognizable only by the count, except in recognized credential access.
- **Categories** are based on path and file name. Renamed, unusually placed or short 8.3-named credentials are not recognized as such. An Obsidian vault is recognized only after an access to its `.obsidian` folder has been seen.
- **Program binding:** Very short-lived programs have often already ended at the time of the check. Hash and signature are then considered not confirmed.
- **Storage requirements:** The database grows quickly under high file activity. In a test, it grew by about 12 MB in 20 s with continuous builds. `MaxTotalSizeMB` can therefore take effect well before `RetentionDays`. In that case, [Storage management](#storage-management) applies. Under normal use, the database grew by about 33 MB per hour. The default of 1024 MB then suffices for about 30 hours of operation.

### Network monitoring

- **Blocked connections:** Attempts discarded by the firewall are not shown separately. The WFP source intended for this is not implemented.
- **UDP** has no connection setup. The first and last packet limit the time span. The direction remains unknown.
- **Host names** are derived. If several domains share an address, the wrong name can appear.
- **DNS:** Programs with their own DNS bypass the source. Their connections remain without a host name. With several networks, the same request can appear with two results, for example as successful and as aborted (1223), or as unanswered (1460).

### Packet capture (optional)

- **Scope:** Only IPv4 and IPv6 on Ethernet, loopback and IP adapters. In normal operation, loopback is not captured. Packets with a VLAN tag are not captured either.
- **Individual packets:** At most 2000 per second, plus at most 2000 with DNS or TLS names. Above that, packets count only in the flows. At most 500,000 are stored. At full rate, that is enough for only about four minutes.
- **TLS names** are missing with ECH and QUIC, with heavily fragmented connection setup, and when the ClientHello occupies more than 2048 bytes in one segment.
- **Attribution** to processes succeeds only if ETW has seen the same connection. In a test, this was the case for 94 of 118 TCP and UDP flows.
- **Unknown direction:** If none of the addresses belongs to the adapter, the source is shown as "local".
- **New adapters** are captured up to 30 s later. If an adapter returns after an outage, its addresses are missing for that time. The direction of its packets remains unknown, and the peer's address can appear as its own.
- **Adapter failure** restarts the entire capture, including on the other adapters. Gaps of 1 to 2 s were measured. The Npcap error text in it is in English.
- **Size limit:** When the limit is reached, the capture keeps about a tenth of `MaxTotalSizeMB`, estimated from the line count and name length. With many IPv6 addresses, it can be somewhat more. Beyond that, the oldest packets and flows are deleted.
- **Npcap** processes untrusted data in a third-party driver. OpenSentinel cannot catch errors in that driver.

### Behavior analysis

- **Volatile state:** Processes, facts and open operations are lost on restart. The baseline (24 hours) is kept.
- **Time window:** An archive handover links processes only within 10 minutes. A sequence over a longer time does not form an operation. Operations are rated over 10 minutes. Facts are remembered for 15 minutes.
- **Learning period:** In the first 24 hours, the indicators "new program", "changed program" and "new destination" are missing.
- **Network targets:** Only addresses on the internet are evaluated, not addresses on the local network.
- **Libraries:** Modules loaded before startup are missing. Whether a module is evaluated depends on its location, not on its file extension.
- **Signed and substituted programs:** Signed harmful programs and substituted libraries are detected only partially.
- **Programs that cannot be verified:** Under Windows, the analysis classifies a program without a check result by its location. Outside the protected locations, it counts as not trusted.
- **Script programs:** Node, Python, dotnet and similar programs can trigger a Medium alert, for example when they send data after packing.
- **Command patterns:** Only `certutil` with `-urlcache`, PowerShell with an encoded command, and PowerShell with a hidden window and download are detected. Other commands remain unrated.
- **Defender:** Changes to Windows Defender through WMI appear as changes by `MsMpEng`.
- **Size:** An operation comprises at most 5000 processes. Processes beyond that are missing from the rating.
- **Alert storage:** Many alerts can push out older ones. See [Storage management](#storage-management).
- **Reading with `alerts`:** The command creates `-shm` and `-wal` files next to the database.
- **Mass file changes:** No dedicated rule, for example for ransomware.
- **Computer data through Windows functions:** Anyone who calls functions such as `GlobalMemoryStatusEx`, `GetAdaptersAddresses`, `NetUserEnum`, `GetSystemFirmwareTable` or the CPU instruction `CPUID` directly is **not** visible. Only selected registry values, WMI classes and information tools are detected. Keys that almost every program reads are deliberately missing.
- **Computer data in files:** OpenSentinel does not check the content. "Probably stored" only means that shortly afterwards a data file with a known extension was written. Other extensions, files in protected folders and sending without intermediate storage do not count.
- **Computer data, attribution:** WMI queries without a matching process start time, and queries from other computers, are discarded. Queries that a service makes for a program belong to the service. Information tools count only if an unprotected, unsigned program or a tool such as `cmd` starts them. Tools started directly from Explorer or by a signed program do not count.
- **Computer data, false alarms:** Inventory, diagnostic and installation programs read exactly this information. Programs under `C:\Windows` and in the program folders never raise an alert on their own, not even with `ReportSignedSystemProfiling`. In two hours of normal use, six programs reached the threshold of four kinds, including a browser and a mail program. All of them were in these folders. Signed programs in other locations remain at Information, unless the option is enabled. If it is enabled, they appear as Low or Medium, even if the same operation shows further indicators. Information tools that a signed program starts directly do not count, even then. `cmd` or PowerShell with output to a file can appear as Low.

### Comparison after updates

- **First 24 hours:** Without history, no comparison is possible. Every installed program that reads four kinds of computer data therefore receives one Low alert at the start.
- **Service was off:** An update during this time is detected by the service only through a new hash of the program file. If only a library was replaced, the update goes unnoticed.
- **Late start:** Behavior that appears for the first time more than 30 days after an update does not count as a consequence of the update.
- **Unobserved same behavior:** If a program uses targets or data after an update that it already knew, the result is at most Information. What it transmits in content is not recognizable.
- **Tools:** Programs such as `node`, `python` or `powershell` are not compared. If an installed program starts them with a script, only recognized information tools count for that program.
- **Targets without names** count together as one target. If a program has already contacted addresses without a domain earlier, another one is not noticed. For providers that host many customers under one domain, the comparison distinguishes only known ones, such as `github.io`. From 20 targets on, the service no longer remembers further ones. The alert shows at most 20 and states the total. If another target with a small transfer comes after that, this does not reopen an acknowledged alert.
- **Eviction:** Outside the program folders, the service remembers at most 500 programs. Anyone who starts many signed programs one after another can push out the history of others there. In the database, from 100,000 entries on, only age applies.

### Export

- **No protection after export:** All programs of the user can read the ZIP file. Retention and the size limit do not apply to it.
- **Selection of a program:** Events without a known process are then missing. `summary.txt` states their count. The selection applies to all versions of a program.
- **Duplicate lines** are possible if the service moves data into the archive during the export.
- **Cancellation:** If the database is locked, Ctrl+C takes effect only after up to 30 seconds. If the process is killed, Windows removes the half-written file shortly afterwards.
- **Target:** Names with `~` followed by a digit are rejected, because they can be short names. At least 500 MB must remain free on the drive.
- **Without a running service,** SQLite may create `-wal` and `-shm` files next to the database when reading.
- **Same version required:** Service and user interface must be updated together. Otherwise, they do not connect.

### User interface

- **Same user account:** Programs under the authorized account can do the same as the interface through the pipe: read data, acknowledge alerts and occupy connections. They can also terminate or imitate the interface. The service and monitoring continue to run independently of this.
- **Only one user** per computer can use the interface.
- **Notifications** exist only while the interface is running. Windows does not show notices in the notification area if notifications are switched off or "Do not disturb" is active. Alerts of level Medium are then only in the interface. The interface points out switched-off notifications (`ToastEnabled = 0` of the user), but not "Do not disturb" or other settings that suppress notices. The popup from High upward does not depend on this. Windows shows "OpenSentinel" as the sender.
- **Delay:** The interface queries the service every 3 seconds. This adds to the ETW delay.
- **After the service starts,** the process list is incomplete for a few seconds, until all running processes are captured.
- **Quantities:** At most 1000 alerts, 5000 processes, 300 entries per area of a process and 500 entries per timeline query. If a list is cut short, the interface shows this.
- **Timeline:** Mass accesses in Windows and program folders appear only combined, at the process.
- **Search in the timeline** distinguishes upper and lower case only for umlauts and other non-ASCII characters.
- **Search for sentences:** Reasons and gaps are stored as an identifier with values. The timeline search finds them in every language, but only within the fixed sentence or an inserted value, not across that boundary (it finds "renamed tool", not "tool powershell").
- **Language:** Alerts and gaps from versions before 1.0.0 remain in German. Error texts from Windows and .NET, the event log and the console messages of the commands are not translated.
- **Own alert:** The interface is not signed. Enabling autostart can therefore itself be rated as autostart of an unknown program.
- **`dotnet` telemetry:** After packing documents, it can still trigger an alert of Medium. An exception was rejected because it would be exploitable. Remedy: set `DOTNET_CLI_TELEMETRY_OPTOUT=1`.

### Designs

- When switching designs, the page and the selection remain, but not the scroll position and not the selected tab within a page.
- Switching between light, dark and high contrast in Windows has been tested in the running application only with "Modern" in the overview. "Classic" and the popup have been tested for this only with images that use sample data.

### Storage management

- **Archives cannot be searched in the interface.** The interface shows only the gap with its time span. Administrators can read the archives, see [Installation.md](Installation.md#reading-archives). Windows PowerShell 5.1 reads only the first block of a file, without any message.
- **With sustained high load,** the history reaches back less far than `RetentionDays`. If the archive is also full, the oldest archive is deleted.
- **Retention in archives** applies per day. Entries can remain up to one day longer.
- **Duplicate entries:** After a crash at the wrong moment, a block exists in both the archive and the database. A long-idle connection can be archived and reappear with its totals. Therefore, do not simply add bytes from both sources.
- **Open alerts from High upward** are not protected indefinitely. Above 5000 alerts, or after 365 days, they too are deleted. If a flood starts under constantly changing program paths, the oldest ones are hit.
- **Extreme load:** At about 6000 created files per second, no events were lost in 45 s in the test. This is not a guarantee. A weaker computer, more load or programs with higher priority can still fill the buffer. Losses appear as gaps in the timeline. Memory rose to about 620 MB.
- **Lowered limit:** After a restart with a smaller `MaxTotalSizeMB`, it takes several minutes for large databases to comply.
- **Conversion of older databases:** At the first start, the service rewrites the activity tables. This temporarily needs about as much space again as the database. Measured: 227 MB in 3 s, 899 MB in 11 s. An abort during this does no harm. The next start repeats it. From schema 7 to 9, the service converted a database of 524 MB without noticeable delay.
- **Brief exceeding** of the limit is possible with large write volumes on slow computers or drives. In a CI test, it was about 10%. The next storage operation corrects it. It can last longer if another program keeps the database open for reading permanently, or locks archives against deletion. The service reports cleanup errors with event 1310.

### Stability

- **Damaged database:** The service starts a new one. Earlier entries and alerts are then only in the file that was set aside, and the 24-hour learning period starts again. Damage becomes apparent only when the affected part is read. Setting the file aside fails as long as someone is reading it. The service keeps trying.
- **Full disk:** Held-back data exists only in memory. What does not fit is discarded and counted.
- **Hard abort:** The ETW sessions keep running until the service or Windows restarts. The next start takes them over and ends the sessions of functions that have since been switched off.
- **Priority:** The service runs one level above normal. On computers with few cores, this can noticeably slow other programs under full load. Only one computer with 8 logical cores has been measured.
- **Clock change:** The comparison takes place at most once per second. Events that arise at the moment of the change can appear with the old time. Tested only with unit tests. The computer's clock was not changed.
- **Sleep:** After waking up, monitoring continues. The time in between does not appear as a gap, because nothing could run during it.
- **Long run:** Two hours have been tested, not days. The test lay within the 24-hour learning period, in which new and changed programs are not yet evaluated. The number of false alarms afterwards has not been measured. Later, at about 45 minutes of use of other programs, the service reported only Information, even after the learning period was artificially ended. That is too short to draw conclusions.

### Installation

- **Not signed:** SmartScreen and the administrator prompt name an unknown publisher. The SHA-256 checksum shows only that the file is the one from the release.
- **.NET is included:** Windows Update does not update it. Security updates come only with a new version of OpenSentinel, and OpenSentinel does not search for them itself.
- **One account:** Only the account that was signed in during installation can view the data. Other accounts on the same computer are monitored, but do not see any alerts.
- **Autostart of other accounts:** Uninstalling removes the autostart only for accounts that are currently signed in. A leftover entry points to nothing. Likewise, it deletes `ui.json` only for the registered account.
- **Traces that Windows itself creates** remain after uninstalling: for example, entries in `HKCU\…\Start\TileProperties`, in the notification center, in the compatibility store and in the event log. OpenSentinel does not change these Windows management data.
- **Abort during update:** From the point of copying on, an update can no longer be aborted. If the installer is terminated hard, monitoring stays stopped until the installer has run again.

## 3. Project risks

| Risk | Consequence | Countermeasure |
|---|---|---|
| Too many file events | load, losses | own session, summary, load measured (section 5) |
| Incomplete process attribution | false suspicion | store attribution quality; no high risk level at `unknown` |
| False alarms (backup, virus scanner, indexing service) | alerts are ignored | rate only event chains, exceptions, test data set |
| Sensitive metadata in the database | privacy problem if accessed by third parties | access rights, redaction, short retention |
| Service with high rights | attack target | small pipe interface, strict checks, security review |
| Providers change per Windows version | missing fields | check event version, fallback path, test on Windows 10 and 11 |
| Npcap open to all users | every program can capture | show a notice if the restriction to administrators is off; never change it ourselves |

## 4. Not yet tested in practice

Still open:

| No. | Test |
|---|---|
| V2 | Start event on Windows 10: version and `ProcessSequenceNumber` |
| W2 | Computer data in virtual machines: keys of VirtualBox, VMware and Hyper-V guest only from documentation |

**Spoofability:** Normal users cannot register as a source of the kernel providers for processes, files, registry and network (tested, access denied). For the **DNS client, it is possible**. The event header nonetheless names the real sender. For this reason, only events of the Windows DNS service count. Tested only under Windows 11. Software with administrator rights can still forge all sources.

## 5. Tested in practice

On 2026-12-31 with a test program and administrator rights on Windows 11 Pro, build 26200:

| No. | Result |
|---|---|
| V1 | 400 of 400 short-lived processes with the correct command line. With a second private system session in parallel: 200 of 200 in both. The `NT Kernel Logger` was not part of the test |
| V2 | Start event version 4 with sequence numbers; 400 of 400 processes with correct start, end, exit code, path and parent process. Inventory: 262 of 263 running processes |
| V3 | After a hard abort, sessions keep running and can be taken over under the same name. A session ended from outside is noticed after 36 ms |
| V4 | Process ID correct for direct accesses. For copying and delayed writing, PID 4 appears there. Then the opening process counts. Memory-mapped files produce no read event |
| V5 | `FilePath` is the **new** name when renaming. The old name comes from the opening |
| V6 | Idle: about 1,000 file and 3,000 to 4,000 registry events/s. Four parallel builds: about 40,000 file events/s |
| V7 | TCP, UDP and QUIC, inbound and outbound: correct process ID in the payload, not in the event header. Ports in network byte order, byte counts for TCP and UDP exact. About 2,200 events/s baseline load |
| V8 | Events 3018 and 3020 come from the DNS service and name the requesting process. 3006 and 3008 come from the program itself |

**Own load** of the service with packet capture enabled, one run on the same computer. 100% corresponds to one processor core:

| Section | CPU | Memory |
|---|---|---|
| Start, 12 s, with initial check of all running programs | 62% | 130 MB |
| Idle, 10 s | 1% | 126 MB |
| Continuous builds, 20 s | 13% | 322 MB |

About 32,000 packets were captured in this run. In no section did the service report a gap or lost events. A run over two hours is listed under "Stability".

No event was lost in V1 to V3 and in V7. Delivery took 0.8 s at the median, at most 1.3 s.

**Behavior analysis**, with administrator rights on Windows 11:

| Test | Result |
|---|---|
| Test chain: read 25 files, archive, child process, transfer over loopback, real ETW sessions | recognized as at least High |
| The same chain with 3 files | no alert from Medium upward |
| Rating of a process tree with 5000 processes | about 0.2 s per evaluation |
| Service under normal use (builds, Git, packing archives, web retrieval, PowerShell, Python), two runs, in the second the learning period artificially ended | no High, no Critical, no gaps, no own network endpoints. Two alerts of Medium (45 and 55 points) after packing documents. Afterwards, `dotnet` sent about 11 KB |

Load in the trial run (100% corresponds to one processor core): start 77% over 12 s, idle 1.4%, use 8.6 to 10.6%. Memory 145 to 240 MB.

**User interface and pipe**, without administrator rights on Windows 11. In this test, the pipe server ran under a name without the protected prefix, because that prefix requires administrator rights:

| Test | Result |
|---|---|
| Create a pipe under the protected prefix | denied without administrator rights |
| Whole service with administrator rights, access via the protected pipe (CI only, Windows Server) | status and process list arrive |
| Access by an unregistered user | denied |
| Access via SMB (computer name and 127.0.0.1) | denied. Without `PIPE_REJECT_REMOTE_CLIENTS`, access via the computer name got through |
| Second instance of the pipe by the authorized user | denied |
| Interface logic on the real pipe server and a real database: status, processes, timeline, acknowledgement, failure | passed |
| Interface started without service | runs without administrator rights, reports the missing connection. No TCP or UDP endpoints, 146 MB |
| Second start; name occupied by another program | shows the first window; starts anyway |
| Popup on screen | in the foreground, does not take keyboard focus |
| Process tree with a chain of 20,000 processes | displayed, no crash |

**Service and user interface together**, on Windows 11. Service with administrator rights in the console, user interface without:

| Test | Result |
|---|---|
| All tests with administrator rights | 1111: 1105 passed, 0 failed, 6 skipped |
| Connection via the protected pipe | rejected in the first run. The service had to load a library under the client's identity and was not allowed to. Fixed; OK in the second run |
| Overview, alerts, processes, timeline | real data, 268 processes |
| Harmless test alert: read and pack 30 sample documents | shown, acknowledged, open again after the rise from Low to Medium |
| Notice in the notification area for the test alert | did not appear. Windows notifications are switched off for the account on the development system (`ToastEnabled = 0`), probably the cause |
| Load of the service | at most 221 MB, about 11 seconds of CPU time in 2 minutes, of which 8 at startup. No gaps, no network endpoints |

Both runs lasted only about two to three minutes.

**Storage management and computer data**, on Windows 11, service with administrator rights in the console, `MaxTotalSizeMB` 100, user interface and running queries at the same time. Load: four writers with many small files and continuous builds:

| Run | Files per second | Largest total | Lost file events |
|---|---|---|---|
| 1, before the rework, 290 s | 6650 | **285 MB, limit not kept** | about 70,000 to 140,000 per 5 s |
| 2, schema 7, 150 s | 6100 | 102 MB, above the limit at 16 of 773 measurement points | several hundred thousand |
| 3, final state, 100 s | 7400 | **93.3 MB** | 3956 |

| Test | Result |
|---|---|
| Hard abort, then check (runs 1 to 3) and restart (runs 1 and 2) | database undamaged, all archives readable, open High alert retained |
| Password in command lines | neither in the database nor in archives in plain text |
| Popup for a real High alert | visible in all three runs |
| Pipe response times under load (run 3) | median 8 to 27 ms, at most 962 ms |
| Program reads processor, hardware, memory, user accounts and network via registry and WMI and writes a file (run 2) | Medium alert, 50 points, with the correct program and evidence |
| WMI session in the test: process ID and start time | match |
| Network endpoints of the service | none |

**Stability**, on Windows 11 with 8 logical cores, service with administrator rights in the console.

The same load with the old and new state, 45 s, `MaxTotalSizeMB` 100:

| State | Files per second | Highest buffer fill (of 300,000) | Lost file events | Memory | Largest total |
|---|---|---|---|---|---|
| before the improvement | 6226 | 300,000 | 76,197 | 791 MB | 66.0 MB |
| after | 6092 | 89,659 | 0 | 625 MB | 86.9 MB |

Two hours of normal use with user interface. 100% corresponds to one processor core:

| Measurement | Service | User interface |
|---|---|---|
| CPU average (highest minute value) | 1.0% (7.5%) | 0.4% (7.0%) |
| Memory average (highest value) | 249 MB (381 MB) | 224 MB (244 MB) |
| Private memory, first and last half hour | 213 and 193 MB | 147 and 165 MB |
| Handles | 604 to 631 | 594 to 720 |
| Network events, of 9,267,407 from all programs | 0 | 0 |
| TCP and UDP endpoints in 115 queries | 0 | 0 |

| Test | Result |
|---|---|
| Cross-check of the network measurement: own connection of the measuring program | recognized |
| Data folder in the long run | from 3.5 to 70.4 MB, database undamaged |
| Alerts and loss gaps in the long run | none |
| Sleep of almost five minutes | all seven sessions kept running, events arrived |
| Computer data: kinds per process within two minutes (196 processes) | one kind 157, two 23, three 9, four 3, five 4 |
| Hard abort and restart | orphaned sessions taken over, database undamaged |
| Each of the seven sessions ended from outside | back after 1.1 s, one gap recorded each |
| Damaged database at start | replaced after 0.3 s, gap recorded |
| Disk full during operation (virtual drive, 300 MB) | service keeps running. Saved after freeing space, database undamaged |
| Second service with the same data folder | waits, takes over after the first one ends |
| Start with a completely full disk | **not tested**: in the trial, the free 300 KB were sufficient. The same sequence is only tested with a locked data folder |

**Extensions**, on Windows 11, service with administrator rights in the console, user interface without. 100% corresponds to one processor core.

| Test | Result |
|---|---|
| Change design and language with the window open, in the notification area and with a popup open | without restart, page and alert remain |
| Switch Windows to light, dark and high contrast ("Modern", overview) | colors applied immediately, readable |
| Notice from Windows for a test alert of Medium (P1) | appeared, about 14 s after program start |
| Each of the five notification levels with test alerts | 1 only Critical, 2 from High, 3 from Medium, 4 from Low, 5 also Information. Popup from High; at level 1 only for Critical |
| Installed test program reads computer data for the first time after an update, also if only the library was replaced (baseline artificially moved three days earlier) | Medium, reported at the default level |
| The same with a program that read the data before | Information, no notice |
| Switch a real database from schema 7 to 9, 524 MB | without noticeable delay, undamaged, old alert retained |
| CPU under high file load, before and after these extensions | both about 31%. With simultaneous archiving, about 45% |
| Size limit 1024 MB under load | at most 1003 MB, no loss gaps |
| Export of all data including the archive | 30 s via the command, 54 s via the interface, 26 MB |
| Export of one program | 26 to 28 s, contains only this program, also from the archive |
| Export cancelled with Ctrl+C (three times), UAC prompt denied | no file remains, the interface reports the cancellation |
| Network endpoints of the service in all measurements | 0 |

**Packet capture**, several adapters:

| Test | Result |
|---|---|
| Ten minutes of capture, about six of them with load from the internet, 725 MB. Afterwards the remote end throttled | about 4% CPU, memory at most 296 MB and constant, no lost packets |
| One minute of load from the local network, 4 MB/s | about 4% CPU, no lost packets. Above 2000 per second, packets count only in the flows, as intended |
| "Ethernet" switched off and on again | one gap of 1 to 2 s each, then packets again |
| Sleep, just under four minutes | capture and monitoring continued on their own |
| Capture at the size limit, 1024 MB, before the fix | **no packet remained stored**. About 1.3 million entries deleted immediately within eleven minutes |
| The same after the fix, limit 100 MB, 75 s of file and network load at the same time | 50,091 packets and all flows remain (about 10%). Total at most 90.8 MB. About 51% CPU, 621 MB memory |
| Computer without Npcap | in CI (Windows Server), the service starts and ends cleanly with capture enabled. Longer operation with the user interface **not tested** |

**Installer**, in the Windows Sandbox with Windows 11, build 26100, without an existing OpenSentinel and without Npcap. `scripts/Test-Installer.ps1` ran 63 checks without errors, also in CI on Windows Server:

| Test | Result |
|---|---|
| New installation | 7 s. The service runs automatically as LocalSystem, all seven sessions active, access and autostart for the signed-in account |
| Program folder | no file and no folder changeable for normal users. Another location is rejected |
| Service terminated hard | Windows restarts it, sessions taken over |
| Update while the user interface is running | 9 s. Settings identical character by character, database retained, disabled autostart stays off, no old files |
| Older version | rejected, service keeps running |
| Installer terminated hard during copy and service deleted, then repair | fully restored, data retained |
| Uninstall with retained data, with orphaned sessions and running user interface | only settings and data remain. A new installation takes them over |
| Uninstall with data | no files, no service, no sessions, no own entries in the registry |
| Another administrator account runs the installer | access and autostart go to the signed-in account, not to the installer's account |
| Windows restart | service runs 7 s after system start, all sessions active, user interface in the notification area. Uninstall afterwards without residue |
| Network endpoints of the service | 0 |

Afterwards, on the development system (Windows 11 Pro, with Npcap), through the wizard and with real UAC prompts:

| Test | Result |
|---|---|
| User interface after installation | runs without administrator rights. Program and data folders are locked for the account |
| Windows notices for two test alerts of Medium | logged under "OpenSentinel" |
| Export: UAC prompt denied | no file. "Export cancelled." disappears after 10.0 s |
| Export confirmed | 4.5 s including the prompt. File fully readable |
| Packet capture at the 100 MB limit, 70 s file load and 1,500 DNS queries per second with 247-character names | 23,503 packets remain, share including names about 10.1 MB. Total at most 86.8 MB, database undamaged |
| Uninstall with data | files, services, autostart and start menu as before the installation. Only eight registry entries that Windows itself had created remained and were removed by hand |
