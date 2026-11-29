# PsExec Hunt: SMB Lateral Movement Analysis

CyberDefenders "PsExec Hunt" lab. Analysed in Wireshark from `psexec-hunt.pcapng` on 27-28 Nov 2026.

## Executive summary

A workstation, HR-PC (10.0.0.130), authenticated to 10.0.0.133 over SMB as the account `ssales`, connected to the `IPC$` and `ADMIN$` administrative shares, and wrote `PSEXESVC.exe` to `ADMIN$`. The session then exchanged traffic over PsExec-style named pipes, which is consistent with remote service execution and lateral movement.

Three things make it suspicious:

- A Sales account, `ssales`, driving an administrative tool from an HR workstation is outside any normal pattern.
- `ADMIN$` was connected twice: once to place the tool at 283 s, again at 510 s.
- The named pipes carry the source hostname and process ID, so the direction of the attack is not in doubt.

The capture does not establish whether `ssales` was compromised or legitimately authorized, nor whether the account holds administrative rights on the target. Those questions need host logs and an asset owner, not packets.

## Key findings

| Item | Value |
| --- | --- |
| Source host | HR-PC, 10.0.0.130 |
| Target host | 10.0.0.133 |
| Protocol | SMB over TCP/445, `tcp.stream eq 24` |
| Account | `ssales`, NTLMSSP authentication, first Session Setup at packet 132 |
| Shares | `\\10.0.0.133\IPC$`, then `\\10.0.0.133\ADMIN$` |
| Artifact | `PSEXESVC.exe` written to `ADMIN$`, packet 144 |
| Named pipes | `PSEXESVC-HR-PC-7980-stdin`, `-stdout`, `-stderr`, and `PSEXESVC-HR-PC-7980.key` |
| ATT&CK | T1021.002, T1569.002, T1570 |

## Timeline

| Time | Packets | Event |
| --- | --- | --- |
| 283 s | 132 | Session Setup. NTLMSSP authentication as `ssales` |
| 283 s | 134-135 | Tree Connect Request and Response for `\\10.0.0.133\IPC$` |
| 283 s | 138-139 | Tree Connect Request and Response for `\\10.0.0.133\ADMIN$` |
| 283 s | 140 | Create request on the share root, `File: <share>`, with create contexts MxAc and QFid |
| 283 s | 144 | `PSEXESVC.exe` created on `ADMIN$` |
| 283 s onward | - | Service control traffic over `IPC$`, then named-pipe I/O for stdin, stdout and stderr |
| 510 s | 38470-38471 | Second Tree Connect to `ADMIN$`, 227 s after the first |

Timestamps are seconds into the capture. Packet numbers are from the unfiltered capture.

## Technical walkthrough

### 1. Authentication

The first Session Setup in `tcp.stream eq 24` (packet 132) authenticates as `ssales` with an empty domain field. Later Session Setups in the same stream (packet 535 onward) show an empty user field, which usually means the session reused the authentication already negotiated rather than sending new credentials.

`ssales` reads as a Sales account. PsExec requires administrative rights on the target, so either this account is a local administrator on 10.0.0.133, or its credentials were stolen and reused. The capture cannot tell which.

![Session Setup as ssales and Tree Connects to IPC$ and ADMIN$](ssales-and-tree-connects.jpg)

*NTLMSSP authentication as `ssales` (packet 132), then Tree Connects to `\\10.0.0.133\IPC$` (134) and `\\10.0.0.133\ADMIN$` (138). Filter: `tcp.stream eq 24`.*

### 2. Two administrative shares, two different jobs

There are three Tree Connect Requests in the stream, at packets 134, 138 and 38470.

The Info column truncates the share path, but the request lengths settle it: 164 bytes for the first and 168 for the second. The 4-byte difference is two UTF-16 characters, which matches `IPC$` (4 characters) against `ADMIN$` (6). Reading the Path field confirmed the guess:

- 134-135: `IPC$`, the share PsExec uses for the remote service control (svcctl) conversation.
- 138-139: `ADMIN$`, where the executable is written and run from.
- 38470-38471: `ADMIN$` again, 227 seconds later.

### 3. Tool transfer to ADMIN$

Packet 140 is a Create request on the root of the share: the filename field is empty and the create contexts (MxAc and QFid) are routine. Nothing in it names a file, which is expected when the client opens the share itself.

Packet 144 names the file: `PSEXESVC.exe`, written to `ADMIN$`. This is the primary indicator of compromise in the capture, and it is the artifact a host-based investigation would look for on disk.

![PSEXESVC.exe created and written to ADMIN$](psexesvc-exe-transfer.jpg)

*`PSEXESVC.exe` created on `ADMIN$` (packet 144), then written in 64 KB chunks. Filter: `tcp.stream eq 24 && smb2.filename contains ".exe"`.*

### 4. Remote execution and named pipes

After the transfer, the session carries PsExec's named pipes: `PSEXESVC-HR-PC-7980-stdin`, `-stdout`, `-stderr`, plus `PSEXESVC-HR-PC-7980.key`. They carry the command sent to the remote service and the output it returned.

![PsExec named pipes PSEXESVC-HR-PC-7980-stdin, -stdout and -stderr](psexesvc-named-pipes.jpg)

*PsExec's named pipes, `PSEXESVC-HR-PC-7980-stdin/stdout/stderr`. The hostname and PID in the pipe names belong to the machine that ran the tool, not the target. Filter: `tcp.stream eq 24 && smb2.filename contains "PSEXESVC-"`.*

### 5. The second ADMIN$ connection (open question)

The second connection to `ADMIN$` at 510 s is the loose end. PsExec removes the service and deletes `PSEXESVC.exe` when it finishes, so cleanup is the obvious hypothesis. A second execution is the other. The capture can decide between them, but not from the Tree Connect alone: the Create and SetInfo operations on the exe need checking for `DELETE_ON_CLOSE`, and the `IPC$` conversation needs checking for a service deletion call. I have not confirmed either, so this stays open.

## Why the pipe names matter

PsExec names its pipes `PSEXESVC-<host>-<pid>-stdin`, where `<host>` is the machine that ran psexec and `<pid>` is that process's ID on it. `HR-PC` and `7980` therefore belong to the source, not the victim.

That fixes the direction of the attack: 10.0.0.130 is HR-PC, the machine running psexec, and 10.0.0.133 is the target. It also makes the finding worse. A normal HR workstation was used to run administrative commands against another host, which suggests HR-PC was compromised earlier and reused as a pivot.

## MITRE ATT&CK mapping

| ID | Technique | Tactic | Evidence in this capture |
| --- | --- | --- | --- |
| T1021.002 | SMB/Windows Admin Shares | Lateral Movement | Tree Connect to `ADMIN$` and `IPC$` on 10.0.0.133 as `ssales` |
| T1569.002 | Service Execution | Execution | PsExec service execution over svcctl, with `PSEXESVC` named pipes |
| T1570 | Lateral Tool Transfer | Lateral Movement | `PSEXESVC.exe` copied to `ADMIN$` over SMB |

## What the capture proves, and what it does not

Proves:

- 10.0.0.130 connected to 10.0.0.133 over SMB and authenticated as `ssales`.
- It opened `IPC$` and `ADMIN$`, and wrote `PSEXESVC.exe` to `ADMIN$`.
- PsExec-style named pipes carried the interaction afterward.

Does not prove:

- Whether `ssales` was compromised, shared, or used with the owner's knowledge.
- Whether `ssales` is an administrator on 10.0.0.133.
- Whether the activity was authorized by IT.
- Whether the second `ADMIN$` connection was cleanup or a second run.

## Detection and response

### Containment first

Isolate HR-PC (10.0.0.130) pending forensic imaging. Treat 10.0.0.133 as potentially compromised too: the service PsExec starts runs as SYSTEM, so the target may have executed whatever the operator sent.

### Event IDs to hunt

| Event ID | Log | What to look for |
| --- | --- | --- |
| 7045 | System | New service installed. PsExec registers a service named `PSEXESVC` |
| 4697 | Security | Service installed, the audit-side view of the same event |
| 4624 (Type 3) | Security | Network logon from 10.0.0.130 for `ssales` |
| 4672 | Security | Special privileges assigned to a new logon, expected when the service runs as SYSTEM |
| 5140 / 5145 | Security | Network share object accessed, and detailed file share access to `ADMIN$` |
| 1 (Sysmon) | Sysmon | Process creation: `services.exe` spawning `PSEXESVC.exe` |
| 11 (Sysmon) | Sysmon | File created, typically `C:\Windows\PSEXESVC.exe` on the target |
| 17 / 18 (Sysmon) | Sysmon | Pipe created and connected, name starting `PSEXESVC-` |

### Questions the PCAP cannot answer

- Does `ssales` hold administrative rights on 10.0.0.133?
- Was the account compromised, and if so, how?
- Was this an authorized IT action?
- Does 10.0.0.133 show outbound SMB to further hosts afterward?

## Wireshark filters used

- `tcp.stream eq 24` isolates the SMB conversation between 10.0.0.130 and 10.0.0.133.
- `tcp.stream eq 24 && smb2.cmd == 3` lists the Tree Connects and their share paths.
- `tcp.stream eq 24 && smb2.cmd == 5 && smb2.filename` lists the Create requests that name a file.
- `tcp.stream eq 24 && smb2.filename contains ".exe"` finds the transferred executable directly.
- `tcp.stream eq 24 && ntlmssp.auth.username` shows the account used to authenticate.

## Lessons learned

- Pipe names are cheap attribution. A hostname and a PID in a pipe name told me which side was the attacker without any host data.
- Truncated columns still carry evidence. Two request lengths that differed by 4 bytes pointed at `IPC$` versus `ADMIN$` before I read the path field, and the guess held up.
- Separate what the capture shows from what it means. The PCAP shows a tool transfer and a session. Whether that is an intrusion depends on authorization and account rights, which live on the hosts.
- Deleting the tool does not delete the activity. Removing `PSEXESVC.exe` hides the binary, not the service registration, the authentication, or the packets.

## References

- MITRE ATT&CK T1021.002, SMB/Windows Admin Shares: https://attack.mitre.org/techniques/T1021/002/
- MITRE ATT&CK T1569.002, Service Execution: https://attack.mitre.org/techniques/T1569/002/
- MITRE ATT&CK T1570, Lateral Tool Transfer: https://attack.mitre.org/techniques/T1570/
