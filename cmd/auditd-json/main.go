package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/pkg/errors"
)

// stats count up from when the process started. Only the main loop touches
// them, it publishes a copy for /metrics.
type stats struct {
	recordsRead     uint64
	eventsWritten   uint64
	parseErrors     uint64
	lateRecords     uint64
	forcedFlushes   uint64
	extraRecords    uint64
	truncatedEvents uint64
	truncations     uint64
	positionLost    uint64
}

func main() {
	var arguments struct {
		input            string
		output           string
		journal          bool
		position         string
		idleFlush        time.Duration
		flushDistance    uint64
		maxInflight      int
		maxInflightBytes int
		maxOutputSize    int64
	}
	flag.StringVar(
		&arguments.input,
		"input",
		"/var/log/audit/audit.log",
		"The audit log to read, rotated copies are found next to it",
	)
	flag.StringVar(
		&arguments.output,
		"output",
		"/var/log/auditd-json/events.json",
		"Where to write one JSON event per line",
	)
	flag.BoolVar(
		&arguments.journal,
		"journal",
		false,
		"Write events to stdout for the journal instead of to --output",
	)
	flag.StringVar(
		&arguments.position,
		"position",
		"/var/lib/auditd-json/position.json",
		"Where to save how far into the audit log we are",
	)
	flag.DurationVar(
		&arguments.idleFlush,
		"idle-flush",
		2*time.Second,
		"Write an event once it has not gotten a record for this long",
	)
	flag.Uint64Var(
		&arguments.flushDistance,
		"flush-distance",
		5000,
		"While catching up, write an event once this many lines were read since its last record",
	)
	flag.IntVar(
		&arguments.maxInflight,
		"max-inflight",
		10000,
		"Most events to hold at once, the oldest is written when there are more",
	)
	flag.IntVar(
		&arguments.maxInflightBytes,
		"max-inflight-bytes",
		16*1024*1024,
		"About how much memory the events in flight may use, the oldest events are written when they use more",
	)
	flag.Int64Var(
		&arguments.maxOutputSize,
		"max-output-size",
		64*1024*1024,
		"Rotate the output to .1 once it is this big",
	)
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	ctx, stop := signal.NotifyContext(
		context.Background(),
		syscall.SIGTERM,
		syscall.SIGINT,
	)
	defer stop()

	if err := run(
		ctx,
		log,
		arguments.input,
		arguments.output,
		arguments.journal,
		arguments.position,
		arguments.idleFlush,
		arguments.flushDistance,
		arguments.maxInflight,
		arguments.maxInflightBytes,
		arguments.maxOutputSize,
	); err != nil {
		log.Error("auditd-json failed", "err", err)
		os.Exit(1)
	}
}

func run(
	ctx context.Context,
	log *slog.Logger,
	inputPath, outputPath string,
	journal bool,
	positionPath string,
	idleFlush time.Duration,
	flushDistance uint64,
	maxInflight, maxInflightBytes int,
	maxOutputSize int64,
) error {
	counters := &stats{}

	// Without a socket from auditd-json.socket there are no metrics, the
	// service has no network of its own to listen on.
	listener, err := systemdListener()
	if err != nil {
		return err
	}

	exporter := &metrics{}
	if listener != nil {
		stop := serveMetrics(log, listener, exporter)
		defer stop()
	} else {
		log.Info("no socket from systemd, metrics are off")
	}

	saved, err := loadPosition(positionPath)
	if err != nil {
		return err
	}

	var out *output
	if journal {
		log.Info("writing events to stdout for the journal")
		out = journalOutput(os.Stdout, counters)
	} else {
		out, err = openOutput(outputPath, maxOutputSize, counters)
		if err != nil {
			return err
		}
	}

	defer out.close()

	input, err := openTail(inputPath, saved, log, counters)
	if err != nil {
		return err
	}
	defer input.close()

	group := newGrouper(
		idleFlush,
		flushDistance,
		maxInflight,
		maxInflightBytes,
		out.write,
		counters,
	)

	now := time.Now()
	handle := func(line string, start filePosition, tooLong bool) error {
		counters.recordsRead++
		if tooLong {
			counters.parseErrors++
			return out.write(
				errorEvent(
					line,
					errors.New("line is too long to be an audit record"),
				),
			)
		}

		item, err := parseRecord(line)
		if err != nil {
			counters.parseErrors++
			return out.write(errorEvent(line, err))
		}

		return group.add(item, start, input.lines, now)
	}

	// The output has to be on disk before the position that covers it is
	// saved. Otherwise a crash could skip events, this way it can only repeat
	// some.
	var lastSaved filePosition
	checkpoint := func() error {
		position, ok := group.oldestStart()
		if !ok {
			position = input.position()
		}

		if position == lastSaved && !out.pending() {
			return nil
		}

		if err := out.sync(); err != nil {
			return err
		}

		if err := savePosition(positionPath, position); err != nil {
			return err
		}

		lastSaved = position
		return nil
	}

	publish := func() {
		exporter.publish(snapshot{
			stats:         *counters,
			inflight:      len(group.pending),
			inflightBytes: group.pendingBytes,
			lagBytes:      input.lag(),
		})
	}

	if err := sdNotify("READY=1"); err != nil {
		return err
	}

	watchdog := watchdogInterval()
	var lastPing, lastCheckpoint time.Time
	wait := time.NewTimer(0)
	defer wait.Stop()

ReadLoop:
	for {
		now = time.Now()
		atEnd, err := input.read(now, handle)
		if err != nil {
			return err
		}

		if err := group.flushStale(now, input.lines, atEnd); err != nil {
			return err
		}

		if now.Sub(lastCheckpoint) >= time.Second {
			lastCheckpoint = now
			if err := checkpoint(); err != nil {
				return err
			}

			publish()
		}

		if watchdog > 0 && now.Sub(lastPing) >= watchdog/4 {
			lastPing = now
			if err := sdNotify("WATCHDOG=1"); err != nil {
				log.Warn("failed to ping the systemd watchdog", "err", err)
			}
		}

		if !atEnd {
			select {
			case <-ctx.Done():
				break ReadLoop
			default:
				continue
			}
		}

		wait.Reset(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			break ReadLoop
		case <-wait.C:
		}
	}

	log.Info("shutting down, writing everything that is still in flight")
	if err := sdNotify("STOPPING=1"); err != nil {
		log.Warn("failed to tell systemd we are stopping", "err", err)
	}

	if err := group.flushAll(); err != nil {
		return err
	}

	return checkpoint()
}
