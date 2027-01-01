package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type runFiles struct {
	input    string
	output   string
	position string
}

func newRunFiles(t *testing.T) runFiles {
	dir := t.TempDir()
	return runFiles{
		input:    filepath.Join(dir, "audit.log"),
		output:   filepath.Join(dir, "events.json"),
		position: filepath.Join(dir, "position.json"),
	}
}

// StartRun runs the service in the background with file output. The returned
// function stops it the way SIGTERM does and returns what run returned.
func StartRun(t *testing.T, files runFiles, idleFlush time.Duration) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(
			ctx,
			slog.New(slog.NewTextHandler(io.Discard, nil)),
			files.input,
			files.output,
			false,
			files.position,
			idleFlush,
			5000,
			10000,
			16*1024*1024,
			64*1024*1024,
		)
	}()

	return func() error {
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			require.FailNow(t, "run did not stop")
			return nil
		}
	}
}

func AppendLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	require.NoError(t, err, "must open audit log")
	defer file.Close()
	_, err = file.WriteString(strings.Join(lines, "\n") + "\n")
	require.NoError(t, err, "must write audit log")
}

func ReadEvents(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}

	require.NoError(t, err, "must read output")
	var events []map[string]any
	for line := range strings.SplitSeq(strings.TrimSuffix(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}

		var event map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &event), "must be valid json: %s", line)
		events = append(events, event)
	}

	return events
}

func EventIds(events []map[string]any) []string {
	var ids []string
	for _, event := range events {
		if id, ok := event["id"].(string); ok {
			ids = append(ids, id)
		}
	}

	return ids
}

func TestRun(t *testing.T) {
	first := []string{
		`type=SYSCALL msg=audit(1798779962.435:1): arch=c000003e syscall=59 success=yes comm="ls"`,
		`type=EXECVE msg=audit(1798779962.435:1): argc=2 a0="ls" a1="-l"`,
	}
	second := []string{
		`type=SYSCALL msg=audit(1798779963.000:2): arch=c000003e syscall=59 success=yes comm="id"`,
	}

	t.Run("writes events and talks to systemd", func(t *testing.T) {
		files := newRunFiles(t)
		messages := ListenNotify(t, filepath.Join(t.TempDir(), "notify"))
		t.Setenv("WATCHDOG_USEC", "400000")
		t.Setenv("WATCHDOG_PID", "")
		AppendLines(t, files.input, first...)
		AppendLines(t, files.input, "not an audit record")
		AppendLines(t, files.input, second...)

		stop := StartRun(t, files, 10*time.Millisecond)
		require.Eventually(t, func() bool {
			return len(ReadEvents(t, files.output)) == 3
		}, 10*time.Second, 50*time.Millisecond, "must write every event")
		require.NoError(t, stop(), "must stop cleanly")

		events := ReadEvents(t, files.output)
		assert.ElementsMatch(t, []string{
			"1798779962.435:1",
			"1798779963.000:2",
		}, EventIds(events), "should write both events once")
		var failed map[string]any
		for _, event := range events {
			if event["id"] == "1798779962.435:1" {
				assert.EqualValues(t, 2, event["records"], "should group both records")
				assert.Equal(t, "ls -l", event["EXECVE"].(map[string]any)["cmdline"], "should decode the command")
			}

			if _, ok := event["error"]; ok {
				failed = event
			}
		}

		require.NotNil(t, failed, "should write the bad line as an error event")
		assert.Equal(t, "not an audit record", failed["raw"], "should keep the bad line")

		info, err := os.Stat(files.input)
		require.NoError(t, err, "must stat audit log")
		saved, err := loadPosition(files.position)
		require.NoError(t, err, "must load position")
		require.NotNil(t, saved, "must have saved a position")
		assert.Equal(t, info.Size(), saved.offset, "should save the end of the audit log on shutdown")

		// The socket is read on another goroutine, so the last messages can
		// still be on their way after run returns.
		var received []string
	Receive:
		for {
			select {
			case message := <-messages:
				received = append(received, message)
				if message == "STOPPING=1" {
					break Receive
				}
			case <-time.After(5 * time.Second):
				break Receive
			}
		}

		require.NotEmpty(t, received, "must notify systemd")
		assert.Equal(t, "READY=1", received[0], "should be ready first")
		assert.Contains(t, received, "WATCHDOG=1", "should ping the watchdog")
		assert.Equal(t, "STOPPING=1", received[len(received)-1], "should say it is stopping last")
	})

	t.Run("resumes without losing or repeating events", func(t *testing.T) {
		files := newRunFiles(t)
		t.Setenv("NOTIFY_SOCKET", "")
		AppendLines(t, files.input, first...)

		// With a long idle flush the event stays in flight, so the saved position
		// has to stay at its first line. A crash now would read it again instead
		// of skipping it.
		stop := StartRun(t, files, time.Hour)
		require.Eventually(t, func() bool {
			saved, err := loadPosition(files.position)
			return err == nil && saved != nil
		}, 10*time.Second, 50*time.Millisecond, "must save a position")
		saved, err := loadPosition(files.position)
		require.NoError(t, err, "must load position")
		assert.Zero(t, saved.offset, "should not save past an event that is not written yet")
		assert.Empty(t, ReadEvents(t, files.output), "should still hold the event")

		// Shutting down writes what is in flight.
		require.NoError(t, stop(), "must stop cleanly")
		assert.Equal(t, []string{
			"1798779962.435:1",
		}, EventIds(ReadEvents(t, files.output)), "should write the event on shutdown")

		AppendLines(t, files.input, second...)
		stop = StartRun(t, files, 10*time.Millisecond)
		require.Eventually(t, func() bool {
			return len(ReadEvents(t, files.output)) >= 2
		}, 10*time.Second, 50*time.Millisecond, "must write the new event")
		require.NoError(t, stop(), "must stop cleanly")

		assert.Equal(t, []string{
			"1798779962.435:1",
			"1798779963.000:2",
		}, EventIds(ReadEvents(t, files.output)), "should pick up after the first event without writing it again")
	})
}
