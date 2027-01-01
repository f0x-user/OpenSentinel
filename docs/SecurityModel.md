# Security model

The "Status" column shows what is already implemented. Threats are listed in [ThreatModel.md](ThreatModel.md).

## Privileges

| Part | Account | Task |
|---|---|---|
| Service | LocalSystem | Collect, analyze and store events |
| User interface | signed-in user, not elevated | display, acknowledge alerts |

## Measures

| Measure | Status |
|---|---|
| Configuration is read only from the program folder, not from the current folder | implemented |
| Invalid configuration prevents startup | implemented |
| Own code does not link `System.Net` libraries; the exception is the data type `IPAddress` in ETW and Network | implemented, secured by test |
| Accept DNS events only from the Windows DNS service | implemented |
| Packet capture off by default, read only, without send functions | implemented, secured by test |
| Load `wpcap.dll` only from the Npcap folder under System32 | implemented |
| Keep captured header data at most 24 hours | implemented |
| Warning if Npcap is not restricted to administrators | implemented; the setting is never changed |
| Packages with known vulnerabilities break the build | implemented |
| CI with read rights and actions fixed to commits | implemented |
| Data folder only for SYSTEM and administrators | implemented |
| Redaction of known secrets in command lines | implemented |
| Do not store registry value data and packet contents (from packets only header data, DNS names and TLS server names) | implemented |
| Errors in behavior analysis stop neither monitoring nor storage | implemented |
| Alerts contain only the name of a recognized command pattern, never the command line | implemented |
| Loaded modules are evaluated but not stored | implemented |
| From WMI queries only class name, PID and times are passed on; query text and user name are neither stored nor logged | implemented |
| Analysis log without paths, destinations and program names; control characters in alert texts replaced | implemented |
| Exceptions by checksum only with full SHA-256 | implemented |
| Alert storage with fixed upper limits and retention; open alerts from High upward give way last | implemented |
| Size limit for all data together; evicted data is recorded | implemented |
| Archives in the protected data folder, only with values from the database that are already redacted, same retention period | implemented |
| Reading through `alerts` changes no data | implemented |
| Export only with administrator rights, only as a new file on a local drive, without links in the path; on error or cancel no file remains | implemented, cancel and denied UAC prompt tested in practice |
| Pipe only local, access via user SID, check of the counterpart on both sides | implemented, secured by tests |
| No pipe without a registered user | implemented |
| User interface only reads and acknowledges alerts; it cannot disable or delete anything | implemented |
| Log of changed settings: comparison at startup, name in the event log (1800), old and new value in the database | implemented |
| No network connections of its own at runtime | implemented, measured for two hours ([Limitations.md](Limitations.md#5-tested-in-practice)) |
| Installation only to `C:\Program Files\OpenSentinel`; no file there is changeable by normal users | implemented, the installer is checked for this |
| Access for the signed-in account, not for the account that confirms administrator rights | implemented, tested with two accounts |
| Installer downloads nothing; Npcap is only mentioned | implemented |
| Deleting user files during uninstall does not follow links | implemented, secured by tests |
| Installer signed | **no**, only a SHA-256 checksum |

## Pipe between service and user interface

The service has high rights, and its data produces a usage profile. For this reason the user interface is treated as untrusted: every message is handled as if it came from an attacker under the authorized account.

**Access**, each level works on its own:

1. **Name:** `\\.\pipe\ProtectedPrefix\Administrators\OpenSentinel`. Under this prefix, only administrators and SYSTEM can create pipes. A normal program cannot occupy the name in advance.
2. **Local only:** `PIPE_REJECT_REMOTE_CLIENTS`. Denying only the NETWORK group is not enough: in a test, an SMB access to the computer's own name still got through. The denial stays as a second barrier.
3. **Access list:** SYSTEM and administrators have full access. The one authorized user has only read and write, without the right to create further instances. No inheritance, no one else.
4. **Check of the counterpart:** After the first read, the service determines the client's user SID and compares it exactly with the registered one. Groups are therefore never accepted, and neither are other administrators.
5. **Check of the service:** The user interface talks only to a pipe owned by SYSTEM or the administrators. It allows the service only to establish its identity (`Identification`), not to act on its behalf.

The authorized user is stored as a SID in `OpenSentinel:Interface:AllowedUserSid`. **Without an entry, there is no pipe.**

**Messages:**

- Length (4 bytes) and JSON. Requests at most 16 KiB, responses at most 8 MiB. The length is checked before memory is reserved.
- Fixed list of requests. Unknown types, unknown or duplicate fields, missing required fields, and values outside the limits end the connection.
- At most 4 connections, one request at a time per connection, fixed time limits for reading, database queries and writing.
- Search texts are passed only as parameters to the database, never into the SQL text.

**What the user interface may do:** read, and acknowledge alerts as seen. It cannot change the configuration, stop monitoring or the service, or delete data. Only someone who may write to the service's program folder can change the service's settings. So a program under the user account cannot disable monitoring through the pipe.

**Acknowledging** records the level that the user has seen. If the alert has since risen to a higher level, the acknowledgement is rejected. If the alert rises later, it is open again. Every acknowledgement is recorded with its identifier in the event log, and the alert remains stored.

**Residual risk:** Programs under the same account can also use the pipe. They can read data, acknowledge alerts or occupy all connections. They can also terminate or imitate the user interface. Windows offers no reliable separation against this.

## What OpenSentinel never does

Record input, screen, audio or clipboard, break TLS, terminate or manipulate processes, change firewall rules, hide itself, or update itself without consent.
