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
  "key": "rule_exec",
  "records": 5,
  "SYSCALL": {"syscall": "59", "comm": "iptables", "exe": "/usr/sbin/xtables-nft-multi", "SYSCALL": "execve", "UID": "root"},
  "EXECVE": {"argc": "7", "argv": ["iptables", "-w", "5", "-S", "SAMPLE-CHAIN-CANARY", "-t", "mangle"], "cmdline": "iptables -w 5 -S SAMPLE-CHAIN-CANARY -t mangle"},
  "PATH": [{"item": "0", "name": "/usr/sbin/iptables"}, {"item": "1", "name": "/lib64/ld-linux-x86-64.so.2"}],
  "PROCTITLE": {"argv": ["iptables", "-w", "5", "-S", "SAMPLE-CHAIN-CANARY", "-t", "mangle"], "cmdline": "iptables -w 5 -S SAMPLE-CHAIN-CANARY -t mangle"}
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
  would. An exec with more arguments than an event can show keeps only the first `EXECVE` records (128 KiB of them),
  the rest still count in `records` and the event gets `truncated: true` and `argv_incomplete: true`.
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

The output rotates itself to `events.json.1` at `--max-output-size` (64 MiB). See
[Shipping to Loki with Alloy](#shipping-to-loki-with-alloy) for how the duplicates and the catch-up after a restart
show up in Loki.

## Journal output

With `--journal` events go to stdout for the journal instead of `--output`, one journal entry per event, and there is
no output file to rotate or ship. The differences from the file:

- Events over 47 KiB are cut down to their top level fields with `truncated: true`, instead of over 128 KiB. journald
  splits longer lines (`LineMax`, 48K) into several entries that are no longer valid JSON.
- An event counts as written once journald has it, and journald only syncs to disk every few minutes. A power loss can
  drop events that the saved position already covers. They are still in the audit log.
- The service's own log lines are in the same unit's journal, events are the lines with an `id`.
- The unit sets `LogRateLimitIntervalSec=0`. Without it journald drops lines past 10000 per 30s, which a busy node
  goes over during a burst.

## Metrics

Prometheus metrics are served at `/metrics` on the socket systemd passes in from
[`auditd-json.socket`](deploy/systemd/auditd-json.socket). The service itself has no network, so without that socket
there are no metrics. To try it locally, `systemd-socket-activate -l 127.0.0.1:9634 ./build/auditd-json ...`.

| Metric | |
|---|---|
| `auditd_json_records_read_total` | Lines read from the audit log |
| `auditd_json_events_written_total` | Events written to the output |
| `auditd_json_parse_errors_total` | Lines written as `{"error": ...}` events, should stay 0 |
| `auditd_json_late_records_total` | Records that came after their event was written, if this goes up `--idle-flush` is too short |
| `auditd_json_forced_flushes_total` | Events written early because of `--max-inflight` or `--max-inflight-bytes` |
| `auditd_json_extra_records_total` | Records put under `extra` |
| `auditd_json_truncated_events_total` | Events cut down to fit Loki's line size limit |
| `auditd_json_input_truncations_total` | Times the audit log was truncated |
| `auditd_json_position_lost_total` | Times the saved position couldn't be found, should stay 0 |
| `auditd_json_inflight_events` | Events still waiting for more records |
| `auditd_json_inflight_bytes` | About how much memory those events use, capped by `--max-inflight-bytes` (16 MiB) |
| `auditd_json_lag_bytes` | How much of the current audit log file hasn't been read yet |

The Go runtime and process metrics are there too.

## Shipping to Loki with Alloy

Give every event its own `time` as the Loki timestamp, not the time Alloy read it. Events are written a little after
they happen (`--idle-flush`), and after a restart auditd-json catches up on everything auditd wrote while it was down,
so read time can be seconds to hours off. Events also aren't written in exact time order, one that is still waiting on
records is written after a later one that was already complete.

Using `time` also takes care of the duplicates from a restart. Loki treats entries in a stream with the same timestamp
and the same line as one entry, and a re-written event has both. That only holds if Alloy keeps the timestamp exactly as
parsed, so set `action_on_duplicate_timestamp = "keep"`. The default `fudge` adds a nanosecond to every event after the
first one in the same millisecond, and a re-written copy can end up with a different one.

```hcl
loki.process "auditd_json" {
  forward_to = [loki.write.default.receiver]

  stage.json {
    expressions = {
      time = "",
      msg  = "",
    }
  }

  // Events go in one stream and auditd-json's own log lines (only there with
  // --journal, they're the ones with a msg) in another, see below.
  stage.template {
    source   = "kind"
    template = "{{ if .msg }}log{{ else }}event{{ end }}"
  }

  stage.labels {
    values = {
      kind = "",
    }
  }

  stage.static_labels {
    values = {
      job = "auditd-json",
    }
  }

  // An {"error": ...} line for something that couldn't be parsed has no time,
  // the default action_on_failure gives it the time of the event before it.
  stage.timestamp {
    source                        = "time"
    format                        = "RFC3339Nano"
    action_on_duplicate_timestamp = "keep"
  }
}
```

Keep `id`, `type`, `key` and the rest out of the labels, every value is a new stream. Filter on them with `| json` in
the query.

With the default `--output`, tail the file. `events.json.1` doesn't need to be in the path, the file source follows the
rotation. Alloy needs read access to `/var/log/auditd-json`, which is `0700` for the service's user, so in Kubernetes
that means a read-only `hostPath` mount and Alloy running as root. It's safe to let Alloy read the file from the start
the first time, everything it sends again collapses in Loki.

```hcl
local.file_match "auditd_json" {
  path_targets = [{
    __path__ = "/var/log/auditd-json/events.json",
    // spec.nodeName, passed in through the downward API.
    hostname = sys.env("NODE_NAME"),
  }]
}

loki.source.file "auditd_json" {
  targets    = local.file_match.auditd_json.targets
  forward_to = [loki.process.auditd_json.receiver]
}
```

With `--journal`, read the unit from the journal. If another journal source already ships every unit, drop
`auditd-json.service` there, or every event goes to Loki a second time stamped with the journal's time.

```hcl
loki.relabel "auditd_json_journal" {
  forward_to = []

  rule {
    source_labels = ["__journal__hostname"]
    target_label  = "hostname"
  }
}

loki.source.journal "auditd_json" {
  matches       = "_SYSTEMD_UNIT=auditd-json.service"
  max_age       = "12h"
  relabel_rules = loki.relabel.auditd_json_journal.rules
  forward_to    = [loki.process.auditd_json.receiver]
}

// In the other journal source's relabel rules:
rule {
  source_labels = ["__journal__systemd_unit"]
  regex         = "auditd-json\\.service"
  action        = "drop"
}
```

### Out of order and late events in Loki

Loki takes entries out of order within a stream, but only back to about an hour before the newest entry it has for that
stream (half the ingester's `max_chunk_age`). Older ones are rejected as too far behind. That's why the service's own
log lines get their own `kind="log"` stream with `--journal`: they're stamped with the current time, and in the same
stream as the events one of them would push the stream ahead of an hours long catch-up and get all of it rejected. In
the event stream the timestamps only go backwards by seconds, the way they're written.

Alert rules see an event only if it's in Loki before the rule's range moves past its `time`. A rule over `[5m]` that
runs every minute has minutes of slack for the normal delay of a few seconds, but it never fires for events that come in
during a catch-up after the service was down. They are still in Loki to look at. Alert on the service being down or
behind instead, `auditd_json_lag_bytes` and `up` from the metrics above.

`truncated: true` events are cut down to stay under Loki's default `max_line_size` of 256 KiB, a longer line is
rejected.

## Install

See [`deploy/systemd/auditd-json.service`](deploy/systemd/auditd-json.service) and
[`auditd-json.socket`](deploy/systemd/auditd-json.socket). auditd's `log_group` has to be set to the `auditd-json`
group so the service can read the audit log without any capabilities.

If your audit rules watch `/var/log/audit` (`-w /var/log/audit/ -p wra`, as the common rule sets do), add
[`deploy/audit/auditd-json.rules`](deploy/audit/auditd-json.rules) ahead of that watch. Without it every time
auditd-json opens the audit log is recorded in the audit log, which it then reads and ships. The rule only skips the
service itself, the binary at `/usr/local/bin/auditd-json` running as `auditd-json` with no login session.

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
