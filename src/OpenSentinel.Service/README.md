# OpenSentinel.Service

Windows service that combines all monitoring components. It can also be started in the console.

Host with configuration, logging and rights check. Monitors processes (`ProcessMonitor`, `ProcessRecorder`), files (`FileMonitor`), registry (`RegistryMonitor`), connections and DNS (`NetworkMonitor`), optional packet capture (`PacketMonitor`), loaded libraries (`ModuleMonitor`) and WMI queries for computer data (`WmiMonitor`). `ActivityMonitor` restarts ended sessions and reports gaps per source. Behavior analysis runs in `AnalysisPipeline` behind an error boundary. Alerts go to the event log. The `alerts` command (`AlertCommand`) outputs stored alerts without starting the service or monitoring. Without administrator rights, the service monitors nothing and creates no data. If Npcap is missing, it only warns, and the rest keeps running. It warns if Npcap is not restricted to administrators, and never changes that setting. `PipeServer` and `RequestHandler` answer requests from the user interface, only for the account from `OpenSentinel:Interface:AllowedUserSid`. Without an entry, there is no pipe. The `export` command (`ExportCommand`) writes stored data to a ZIP file.

**Operation as a service:** Only the installer runs the `setup` command (`SetupCommand`). `configure` enters the account signed in to the session (`SessionUser`, `InterfaceUserSetting`). `remove` stops the user interface and the ETW sessions before uninstalling and, on request, deletes the data. If a component fails unexpectedly, the service reports an error code (`ServiceFailure`) so that Windows restarts it. It writes to the "Application" log, source "OpenSentinel".

Exit code 1 for an invalid configuration.
