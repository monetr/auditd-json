package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTail(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	t.Run("partial last line", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		file, err := os.Create(path)
		require.NoError(t, err, "must create audit log")
		defer file.Close()

		input, err := openTail(path, nil, log, &stats{})
		require.NoError(t, err, "must open tail")
		defer input.close()

		_, err = file.WriteString(
			"type=BPF msg=audit(1.0:1): prog-id=1\ntype=BPF msg=audit(1.0:2): ",
		)
		require.NoError(t, err, "must write audit log")
		lines, _ := ReadLines(t, input)
		assert.Equal(t, []string{
			"type=BPF msg=audit(1.0:1): prog-id=1",
		}, lines, "should only hand out the complete line")
		assert.EqualValues(
			t,
			37,
			input.position().offset,
			"should be at the end of the complete line",
		)

		_, err = file.WriteString("prog-id=2\n")
		require.NoError(t, err, "must write audit log")
		lines, positions := ReadLines(t, input)
		assert.Equal(t, []string{
			"type=BPF msg=audit(1.0:2): prog-id=2",
		}, lines, "should hand out the rest of the line")
		assert.EqualValues(
			t,
			37,
			positions[0].offset,
			"should start where the line started",
		)
	})

	t.Run("rotation", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		require.NoError(
			t,
			os.WriteFile(path, []byte("one\ntwo\n"), 0600),
			"must write audit log",
		)
		counters := &stats{}
		input, err := openTail(path, nil, log, counters)
		require.NoError(t, err, "must open tail")
		defer input.close()

		lines, _ := ReadLines(t, input)
		assert.Equal(t, []string{
			"one",
			"two",
		}, lines, "should read the first file")

		{ // Rotate like auditd does, with a last write to the old file right before.
			file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
			require.NoError(t, err, "must open audit log")
			_, err = file.WriteString("three\n")
			require.NoError(t, err, "must write audit log")
			require.NoError(t, file.Close(), "must close audit log")
			require.NoError(
				t,
				os.Rename(path, path+".1"),
				"must rotate audit log",
			)
			require.NoError(
				t,
				os.WriteFile(path, []byte("four\n"), 0600),
				"must write new audit log",
			)
		}

		lines, positions := ReadLines(t, input)
		assert.Equal(t, []string{
			"three",
			"four",
		}, lines, "should finish the old file and then read the new one")
		assert.EqualValues(
			t,
			0,
			positions[1].offset,
			"should start the new file at the beginning",
		)
		info, err := os.Stat(path)
		require.NoError(t, err, "must stat audit log")
		assert.Equal(
			t,
			inodeOf(info),
			input.position().inode,
			"should be reading the new file",
		)
		assert.Zero(t, counters.positionLost, "should not lose the position")
	})

	t.Run("truncation", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		require.NoError(
			t,
			os.WriteFile(path, []byte("one\ntwo\n"), 0600),
			"must write audit log",
		)
		counters := &stats{}
		input, err := openTail(path, nil, log, counters)
		require.NoError(t, err, "must open tail")
		defer input.close()

		lines, _ := ReadLines(t, input)
		assert.Len(t, lines, 2, "should read the file")

		require.NoError(t, os.Truncate(path, 0), "must truncate audit log")
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
		require.NoError(t, err, "must open audit log")
		_, err = file.WriteString("x\n")
		require.NoError(t, err, "must write audit log")
		require.NoError(t, file.Close(), "must close audit log")

		lines, _ = ReadLines(t, input)
		assert.Equal(t, []string{
			"x",
		}, lines, "should read the file again from the start")
		assert.EqualValues(
			t,
			1,
			counters.truncations,
			"should count the truncation",
		)
	})

	t.Run("resume after two rotations", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		require.NoError(
			t,
			os.WriteFile(path, []byte("one\ntwo\n"), 0600),
			"must write audit log",
		)
		info, err := os.Stat(path)
		require.NoError(t, err, "must stat audit log")
		saved := filePosition{
			inode:  inodeOf(info),
			offset: 4,
		}

		require.NoError(t, os.Rename(path, path+".1"), "must rotate audit log")
		require.NoError(
			t,
			os.WriteFile(path, []byte("three\n"), 0600),
			"must write audit log",
		)
		require.NoError(
			t,
			os.Rename(path+".1", path+".2"),
			"must rotate audit log",
		)
		require.NoError(t, os.Rename(path, path+".1"), "must rotate audit log")
		require.NoError(
			t,
			os.WriteFile(path, []byte("four\n"), 0600),
			"must write audit log",
		)

		counters := &stats{}
		input, err := openTail(path, &saved, log, counters)
		require.NoError(t, err, "must open tail")
		defer input.close()

		lines, _ := ReadLines(t, input)
		assert.Equal(t, []string{
			"two",
			"three",
			"four",
		}, lines, "should pick up in audit.log.2 and work forward")
		assert.Zero(t, counters.positionLost, "should not lose the position")
	})

	t.Run("rotated past while reading", func(t *testing.T) {
		// This is auditd with num_logs=2 rotating twice before we get to the end
		// of our file, the second rotation deletes it.
		path := filepath.Join(t.TempDir(), "audit.log")
		require.NoError(
			t,
			os.WriteFile(path, []byte("one\n"), 0600),
			"must write audit log",
		)
		counters := &stats{}
		input, err := openTail(path, nil, log, counters)
		require.NoError(t, err, "must open tail")
		defer input.close()

		lines, _ := ReadLines(t, input)
		assert.Equal(t, []string{
			"one",
		}, lines, "should read the first file")

		require.NoError(t, os.Rename(path, path+".1"), "must rotate audit log")
		require.NoError(
			t,
			os.WriteFile(path, []byte("two\n"), 0600),
			"must write audit log",
		)
		require.NoError(t, os.Rename(path, path+".1"), "must rotate audit log")
		require.NoError(
			t,
			os.WriteFile(path, []byte("three\n"), 0600),
			"must write audit log",
		)

		lines, _ = ReadLines(t, input)
		assert.Equal(t, []string{
			"two",
			"three",
		}, lines, "should move on to the oldest file that is left")
		assert.Zero(t, counters.positionLost, "should not lose the position")
	})

	t.Run("resume in the middle of a line", func(t *testing.T) {
		// This is what resuming looks like when our file was deleted and a new
		// audit log got its inode.
		path := filepath.Join(t.TempDir(), "audit.log")
		require.NoError(
			t,
			os.WriteFile(path, []byte("one\ntwo\n"), 0600),
			"must write audit log",
		)
		info, err := os.Stat(path)
		require.NoError(t, err, "must stat audit log")

		counters := &stats{}
		input, err := openTail(path, &filePosition{
			inode:  inodeOf(info),
			offset: 2,
		}, log, counters)
		require.NoError(t, err, "must open tail")
		defer input.close()

		lines, _ := ReadLines(t, input)
		assert.Equal(t, []string{
			"one",
			"two",
		}, lines, "should start over at the current file")
		assert.EqualValues(
			t,
			1,
			counters.positionLost,
			"should count the lost position",
		)
	})

	t.Run("position lost", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		require.NoError(
			t,
			os.WriteFile(path, []byte("one\n"), 0600),
			"must write audit log",
		)
		counters := &stats{}
		input, err := openTail(path, &filePosition{
			inode:  1,
			offset: 100,
		}, log, counters)
		require.NoError(t, err, "must open tail")
		defer input.close()

		lines, _ := ReadLines(t, input)
		assert.Equal(t, []string{
			"one",
		}, lines, "should start over at the current file")
		assert.EqualValues(
			t,
			1,
			counters.positionLost,
			"should count the lost position",
		)
	})

	t.Run("line too long", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		long := strings.Repeat("a", readBufferSize+100)
		require.NoError(
			t,
			os.WriteFile(path, []byte(long+"\nshort\n"), 0600),
			"must write audit log",
		)
		input, err := openTail(path, nil, log, &stats{})
		require.NoError(t, err, "must open tail")
		defer input.close()

		var lines []string
		var tooLong []bool
		for range 10 {
			atEnd, err := input.read(
				input.lastCheck,
				func(line string, start filePosition, isTooLong bool) error {
					lines = append(lines, line)
					tooLong = append(tooLong, isTooLong)
					return nil
				},
			)
			require.NoError(t, err, "must read audit log")
			if atEnd {
				break
			}
		}

		require.Len(t, lines, 2, "should hand out both lines")
		assert.True(t, tooLong[0], "should flag the long line")
		assert.Len(
			t,
			lines[0],
			1024,
			"should only hand out the start of the long line",
		)
		assert.Equal(t, "short", lines[1], "should read the line after it")
		assert.False(t, tooLong[1], "should not flag the short line")
	})

	t.Run("position while skipping a long line", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "audit.log")
		long := strings.Repeat("a", readBufferSize+100)
		require.NoError(
			t,
			os.WriteFile(path, []byte("one\n"+long), 0600),
			"must write audit log",
		)
		input, err := openTail(path, nil, log, &stats{})
		require.NoError(t, err, "must open tail")
		defer input.close()

		lines, _ := ReadLines(t, input)
		assert.Len(
			t,
			lines,
			2,
			"should hand out the first line and the start of the long one",
		)
		assert.EqualValues(
			t,
			4,
			input.position().offset,
			"should stay at the start of the long line",
		)

		file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
		require.NoError(t, err, "must open audit log")
		_, err = file.WriteString("\nshort\n")
		require.NoError(t, err, "must write audit log")
		require.NoError(t, file.Close(), "must close audit log")

		lines, _ = ReadLines(t, input)
		assert.Equal(t, []string{
			"short",
		}, lines, "should read the line after the long one")
		assert.EqualValues(
			t,
			4+len(long)+7,
			input.position().offset,
			"should be at the end of the file",
		)
	})
}

func TestPosition(t *testing.T) {
	t.Run("round trip", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "position.json")
		err := savePosition(path, filePosition{
			inode:  12,
			offset: 345,
		})
		assert.NoError(t, err, "should save position")
		result, err := loadPosition(path)
		assert.NoError(t, err, "should load position")
		assert.Equal(t, &filePosition{
			inode:  12,
			offset: 345,
		}, result, "should load what was saved")
	})

	t.Run("no file", func(t *testing.T) {
		result, err := loadPosition(filepath.Join(t.TempDir(), "position.json"))
		assert.NoError(t, err, "should not error")
		assert.Nil(t, result, "should not have a position")
	})
}
