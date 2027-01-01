---
name: insight-traffic
description: Record an owned application's TCP or UDP packets on Windows before launch, then inspect PCAPNG or PCAP files and export binary data with insight-cli traffic.
---

# Insight Traffic 0.9.16

Use a CLI profile with Update permission. No Ghidra session, target or project is required.
Use `insight-cli traffic --help` and each command's help for syntax.

## Prepare

On Windows x64, `insight-cli traffic install` downloads the Wireshark 5.0.1 MSI from
wireshark.org and extracts it into the profile. It leaves the system installation
and drivers alone. Live capture needs [Npcap](https://npcap.com/) and permission to use
its adapters. UDP (including the default of both transports) also needs permission to start a Windows ETW session. If access is denied use an elevated shell or select `--transport tcp`. Use `traffic install --path <directory>` to select an existing Wireshark 5
directory. Other systems can select an existing TShark for offline use.
`traffic doctor --json` reports `offline`, `live` and available Windows adapters. Check live readiness before starting. Actual capture and ETW permissions are exercised by `start`.

## Record

```powershell
$job = insight-cli traffic start --process Client.exe --port 7777,7778 --json | ConvertFrom-Json
# Launch the client after $job.ready is true.
insight-cli traffic status --capture $job.capture --json
insight-cli traffic stop --capture $job.capture --json
insight-cli traffic connections $job.capture --port 7777 --json
```

- By name, record all matching instances, including future launches. Alternatively use
  `--pid 1234`. The process name matches the whole executable name, ignoring case.
- Waiting means no previously observed matching PID is currently running. A process becomes
  visible on its first attributed packet. The pids list includes earlier instances.
- Default to TCP and UDP, either direction and either port endpoint. Omit the port
  for all ports. Narrow with `--transport tcp` or `--transport udp` (`--protocol` is an alias). Automatic selection
  uses loopback and adapters with non-link-local addresses. Override with `--interface`. Repeat `--port` or use a comma-separated list.
- One active capture is selected automatically. Use `--capture cap_...` to disambiguate.
  Use `--duration 30` to stop automatically, including time spent waiting.
  `traffic record --process Client.exe --duration 30` waits for the result.
- Each capture produces one PCAPNG in the profile or at a new `--output` path. Keep it
  private. Packets can contain application data, endpoint addresses and process metadata.
  The profile index retains summaries and paths. It does not duplicate packet data.
- Windows socket tables provide process ownership intervals. UDP also uses send and
  receive events from a temporary, memory-only Kernel-Network ETW session. A short-lived
  socket, shared binding, unsupported packet format or late event can prevent attribution.
  This includes closing TCP packets after a socket disappears and closely spaced UDP
  packets of the same size when the events cannot be matched to the recording.
  Packets with unknown ownership are omitted. Counts of unattributed packets and drops
  cover the adapter and port filter across applications. A partial result can still be
  inspected. Even a completed recording cannot establish that an application sent no traffic.
  Direction identifies the local endpoint, not whether the application read the data.

## Inspect

Use a finished capture ID from `traffic list` or a path to an external PCAPNG or PCAP file.

```sh
insight-cli traffic summary sample.pcapng --json
insight-cli traffic connections sample.pcapng --limit 25 --json
insight-cli traffic packets sample.pcapng --transport tcp --stream 0 --offset 10 --json
insight-cli traffic packet sample.pcapng --frame 12 --json
insight-cli traffic stream sample.pcapng --stream 0 --direction receive --offset 32 --length 128 --json
insight-cli traffic export sample.pcapng --stream 0 --peer 1 --output received.bin
insight-cli traffic stream sample.pcapng --transport udp --stream 1 --json
insight-cli traffic export sample.pcapng --transport udp --stream 1 --frame 42 --output datagram.bin
```

Pick both `transport` and `stream` from the connection row. TCP and UDP have
separate number spaces. `--id` remains an alias for `--stream`. For Insight files,
`send` and `receive` are relative to the selected application. If both endpoints
belong to it, choose a peer for export. For external files use `--peer 0` or
`--peer 1` from the displayed endpoints. Peer 0 is the first source.

Pass `nextOffset` as `--offset` with the same filters to read the next page.
It counts available bytes across the selected data. Each chunk's `offset` is per
direction and includes known gaps. With UDP `--frame` the requested offset starts
at that datagram. `truncated` indicates more pages. `complete: false` indicates
missing bytes in the selected stream, independently of pagination. This describes
the recorded data only. It cannot detect all packets missed before or after a capture.
TCP reassembly keeps the selected stream in memory and follows sequence numbers.
Chunks do not define application messages. Incomplete data cannot be exported.
UDP exports select one frame to preserve boundaries. No TLS decryption is performed.
