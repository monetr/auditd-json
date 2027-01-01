package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/pkg/errors"
)

// stats are counted between stats log lines and reset after each one, except
// for inflight and lag_bytes which are read when the line is written.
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
		position         string
		idleFlush        time.Duration
		flushDistance    uint64
		maxInflight      int
		maxInflightBytes int
		maxOutputSize    int64
		statsInterval    time.Duration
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
		"Most bytes of audit log lines to hold at once, the oldest events are written when there are more",
	)
	flag.Int64Var(
		&arguments.maxOutputSize,
		"max-output-size",
		64*1024*1024,
		"Rotate the output to .1 once it is this big",
	)
	flag.DurationVar(
		&arguments.statsInterval,
		"stats-interval",
		time.Minute,
		"How often to log stats",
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
		arguments.position,
		arguments.idleFlush,
		arguments.flushDistance,
		arguments.maxInflight,
		arguments.maxInflightBytes,
		arguments.maxOutputSize,
		arguments.statsInterval,
	); err != nil {
		log.Error("auditd-json failed", "err", err)
		os.Exit(1)
	}
}

func run(
	ctx context.Context,
	log *slog.Logger,
	inputPath, outputPath, positionPath string,
	idleFlush time.Duration,
	flushDistance uint64,
	maxInflight, maxInflightBytes int,
	maxOutputSize int64,
	statsInterval time.Duration,
) error {
	counters := &stats{}

	saved, err := loadPosition(positionPath)
	if err != nil {
		return err
	}

	out, err := openOutput(outputPath, maxOutputSize, counters)
	if err != nil {
		return err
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

		if position == lastSaved && out.writer.Buffered() == 0 {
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

	logStats := func() {
		log.Info("stats",
			"records_read", counters.recordsRead,
			"events_written", counters.eventsWritten,
			"parse_errors", counters.parseErrors,
			"late_records", counters.lateRecords,
			"forced_flushes", counters.forcedFlushes,
			"extra_records", counters.extraRecords,
			"truncated_events", counters.truncatedEvents,
			"truncations", counters.truncations,
			"position_lost", counters.positionLost,
			"inflight", len(group.pending),
			"lag_bytes", input.lag(),
		)
		if err := sdNotify(fmt.Sprintf(
			"STATUS=%d events written in the last %s, %d in flight",
			counters.eventsWritten,
			statsInterval,
			len(group.pending),
		)); err != nil {
			log.Warn("failed to send status to systemd", "err", err)
		}

		*counters = stats{}
	}

	if err := sdNotify("READY=1"); err != nil {
		return err
	}

	watchdog := watchdogInterval()
	var lastPing, lastCheckpoint time.Time
	lastStats := time.Now()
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
		}

		if now.Sub(lastStats) >= statsInterval {
			lastStats = now
			logStats()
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

	if err := checkpoint(); err != nil {
		return err
	}

	logStats()
	return nil
}
