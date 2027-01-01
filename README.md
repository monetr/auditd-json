# auditd-json

auditd-json tails `/var/log/audit/audit.log`, groups every record of an audit event under its audit Id and writes each
event as one JSON line. Fields auditd hex encodes (commands, paths, proctitle, sudo commands, rule keys) are decoded
into real strings, and commands get an `argv` array plus a `cmdline` that pastes back into bash as the same arguments.

It runs as its own systemd service with no capabilities, no network and read access to nothing but the audit log.

## Output

One event per line, pretty printed here:

```json
{
  "id": "1798779962.435:132552",
  "time": "2027-01-01T05:06:02.435Z",
  "serial": "132552",
  "type": "SYSCALL",
  "key": "sbin_susp",
  "records": 5,
  "SYSCALL": {"syscall": "59", "comm": "iptables", "exe": "/usr/sbin/xtables-nft-multi", "SYSCALL": "execve", "UID": "root"},
  "EXECVE": {"argc": "7", "argv": ["iptables", "-w", "5", "-S", "KUBE-KUBELET-CANARY", "-t", "mangle"], "cmdline": "iptables -w 5 -S KUBE-KUBELET-CANARY -t mangle"},
  "PATH": [{"item": "0", "name": "/usr/sbin/iptables"}, {"item": "1", "name": "/lib64/ld-linux-x86-64.so.2"}],
  "PROCTITLE": {"argv": ["iptables", "-w", "5", "-S", "KUBE-KUBELET-CANARY", "-t", "mangle"], "cmdline": "iptables -w 5 -S KUBE-KUBELET-CANARY -t mangle"}
}
```

- The top level has `id`, `time` (from the audit header), `serial`, `node` (if auditd's `name_format` is set), `type`
  (`SYSCALL` if the event has one, otherwise its first record's type), `key` and `records` (how many lines went in).
- Each record type is an object keyed by its type. `PATH` and `OBJ_PID` are arrays since the kernel writes several per
  event. If any other type shows up twice, the second one goes into `extra` with its `type`.
- Values stay strings, the way auditd wrote them. The uppercase keys are auditd's own `ENRICHED` fields.
- Fields inside `msg='...'` on user space records (sudo, PAM, systemd) are merged into the record. If one has the same
  name as an outer field it gets a `msg_` prefix.
- Bytes that are not valid UTF-8 are written as the text `\xNN` and the original hex goes next to it in `<field>_hex`
  (`argv_hex` for `EXECVE`).
- `late: true` is a record that showed up after its event was already written, `truncated: true` means a value was cut
  to fit under Loki's line size limit, `argv_incomplete: true` means `EXECVE` didn't have every argument `argc` said it
  would.
- A line that can't be parsed is never dropped, it is written as `{"error": "...", "raw": "..."}`.

auditd doesn't write `EOE` records to the log file, so an event is written once it hasn't gotten a record for
`--idle-flush` (2s). While catching up on a backlog it is written once `--flush-distance` (5000) lines went by without
a record for it instead.

## Position and restarts

The position in the audit log is saved to `--position` every second, after the events it covers are on disk. It
points at the start of the oldest event that hasn't been written yet. On start auditd-json finds that file by inode
again, even if auditd rotated it to `audit.log.N` in the meantime, and works forward from there. So after a crash
some events can be written twice, but none are skipped as long as auditd still has the file. Use `count by (id)` when
exact counts matter.

The output rotates itself to `events.json.1` at `--max-output-size` (64 MiB).

## Stats

Every minute (`--stats-interval`) it logs a JSON line to stdout, which ends up in the journal:

`records_read`, `events_written`, `parse_errors`, `late_records`, `forced_flushes`, `extra_records`,
`truncated_events`, `truncations` and `position_lost` are counts since the last stats line. `inflight` is how many
events are still open and `lag_bytes` is how much of the current audit log file hasn't been read yet.

`parse_errors` and `position_lost` should always be 0. If `late_records` isn't, `--idle-flush` is too short.

## Install

See [`deploy/systemd/auditd-json.service`](deploy/systemd/auditd-json.service). auditd's `log_group` has to be set to
the `auditd-json` group so the service can read the audit log without any capabilities.

Release binaries are on the [releases page](https://github.com/monetr/auditd-json/releases) with a `.sha256` next to
each one and a build provenance attestation:

```sh
gh attestation verify auditd-json-v0.1.0-linux-amd64 --repo monetr/auditd-json
```

## Development

Tooling comes from [mise](https://mise.jdx.dev), Go's version comes from `go.mod`.

```sh
mise run build   # build/auditd-json
mise run test
mise run lint
```
