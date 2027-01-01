package main

import (
	"bufio"
	"os"
	"strconv"
	"unicode/utf8"

	"github.com/pkg/errors"
)

// object is a JSON object that keeps its keys in the order they were added,
// this way the fields come out in the same order auditd wrote them. Values can
// be a string, bool, int, []string, *object or []*object.
type object struct {
	members []member
}

type member struct {
	key   string
	value any
}

func (o *object) set(key string, value any) {
	o.members = append(o.members, member{
		key:   key,
		value: value,
	})
}

// add is like set but if the key is already used then the new one will get a
// numbered suffix, like key_2. Objects built from audit records use this since
// nothing stops a record from having the same key twice.
func (o *object) add(key string, value any) {
	if o.has(key) {
		for n := 2; ; n++ {
			suffixed := key + "_" + strconv.Itoa(n)
			if !o.has(suffixed) {
				key = suffixed
				break
			}
		}
	}

	o.set(key, value)
}

func (o *object) has(key string) bool {
	for _, item := range o.members {
		if item.key == key {
			return true
		}
	}

	return false
}

func (o *object) get(key string) (any, bool) {
	for _, item := range o.members {
		if item.key == key {
			return item.value, true
		}
	}

	return nil, false
}

func appendObject(buffer []byte, value *object) []byte {
	buffer = append(buffer, '{')
	for i, item := range value.members {
		if i > 0 {
			buffer = append(buffer, ',')
		}

		buffer = appendString(buffer, item.key)
		buffer = append(buffer, ':')
		buffer = appendValue(buffer, item.value)
	}

	return append(buffer, '}')
}

func appendValue(buffer []byte, value any) []byte {
	switch value := value.(type) {
	case string:
		return appendString(buffer, value)
	case bool:
		if value {
			return append(buffer, "true"...)
		}

		return append(buffer, "false"...)
	case int:
		return strconv.AppendInt(buffer, int64(value), 10)
	case []string:
		buffer = append(buffer, '[')
		for i, item := range value {
			if i > 0 {
				buffer = append(buffer, ',')
			}

			buffer = appendString(buffer, item)
		}

		return append(buffer, ']')
	case *object:
		return appendObject(buffer, value)
	case []*object:
		buffer = append(buffer, '[')
		for i, item := range value {
			if i > 0 {
				buffer = append(buffer, ',')
			}

			buffer = appendObject(buffer, item)
		}

		return append(buffer, ']')
	default:
		panic("unsupported json value type")
	}
}

const hexDigits = "0123456789abcdef"

// appendString writes s as a JSON string. This does not escape HTML the way
// encoding/json does, otherwise 2>&1 would be stored as 2\u003e\u00261 and
// line filters in Loki would stop matching. Control characters (including DEL
// and the C1 range) are escaped so an ANSI escape in a command can't mess with
// a terminal. Bytes that are not valid UTF-8 are written as the text \xNN,
// encoding/json would silently swap them for U+FFFD. Fields that can have bad
// bytes also get a _hex copy next to them so the original is never lost.
func appendString(buffer []byte, s string) []byte {
	buffer = append(buffer, '"')
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"':
				buffer = append(buffer, '\\', '"')
			case c == '\\':
				buffer = append(buffer, '\\', '\\')
			case c == '\n':
				buffer = append(buffer, '\\', 'n')
			case c == '\r':
				buffer = append(buffer, '\\', 'r')
			case c == '\t':
				buffer = append(buffer, '\\', 't')
			case c < 0x20 || c == 0x7f:
				buffer = append(
					buffer,
					'\\',
					'u',
					'0',
					'0',
					hexDigits[c>>4],
					hexDigits[c&0xf],
				)
			default:
				buffer = append(buffer, c)
			}

			i++
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			buffer = append(
				buffer,
				'\\',
				'\\',
				'x',
				hexDigits[c>>4],
				hexDigits[c&0xf],
			)
		case r >= 0x80 && r <= 0x9f:
			buffer = append(
				buffer,
				'\\',
				'u',
				'0',
				'0',
				hexDigits[r>>4],
				hexDigits[r&0xf],
			)
		default:
			buffer = append(buffer, s[i:i+size]...)
		}

		i += size
	}

	return append(buffer, '"')
}

// maxEventSize keeps every line well under Loki's default max_line_size of
// 256 KiB.
const maxEventSize = 128 * 1024

// maxJournalEventSize keeps every line a little under journald's default
// LineMax of 48 KiB. journald splits a longer line into several entries and
// none of them would be valid JSON.
const maxJournalEventSize = 47 * 1024

type output struct {
	path         string
	maxSize      int64
	maxEventSize int
	// journal is set when events go to stdout, which systemd connects to the
	// journal. There is no buffering, rotation or fsync then.
	journal bool
	file    *os.File
	writer  *bufio.Writer
	size    int64
	buffer  []byte
	stats   *stats
}

func openOutput(path string, maxSize int64, stats *stats) (*output, error) {
	result := &output{
		path:         path,
		maxSize:      maxSize,
		maxEventSize: maxEventSize,
		stats:        stats,
	}
	if err := result.open(); err != nil {
		return nil, err
	}

	return result, nil
}

// journalOutput writes events to file, which is stdout outside of tests. Each
// event is one Write call, and os.File serializes writes, so a log line from
// another goroutine can never land in the middle of an event.
func journalOutput(file *os.File, stats *stats) *output {
	return &output{
		maxEventSize: maxJournalEventSize,
		journal:      true,
		file:         file,
		stats:        stats,
	}
}

// reduceEvent keeps what is needed to find an event that is too large to write,
// its top level fields, and drops the records. The top level only ever has the
// fields buildEvent and errorEvent set, and with each string cut short the
// result stays far under maxJournalEventSize even if every byte has to be
// escaped as \u00XX.
func reduceEvent(event *object) *object {
	result := &object{}
	for _, item := range event.members {
		switch value := item.value.(type) {
		case string:
			limit := 256
			switch item.key {
			case "error":
				limit = 1024
			case "raw":
				limit = 2048
			}

			value, _ = capString(value, limit)
			result.set(item.key, value)
		case bool, int:
			if item.key != "truncated" {
				result.set(item.key, value)
			}
		}
	}

	result.set("truncated", true)
	if !result.has("error") {
		result.set("error", "event is too large, records were dropped")
	}

	return result
}

func (o *output) open() error {
	file, err := os.OpenFile(o.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return errors.Wrap(err, "failed to open output file")
	}

	info, err := file.Stat()
	if err != nil {
		file.Close()
		return errors.Wrap(err, "failed to stat output file")
	}

	o.file = file
	o.size = info.Size()
	if o.writer == nil {
		o.writer = bufio.NewWriterSize(file, 64*1024)
	} else {
		o.writer.Reset(file)
	}

	return nil
}

func (o *output) write(event *object) error {
	o.buffer = appendObject(o.buffer[:0], event)
	if len(o.buffer) > o.maxEventSize {
		o.buffer = appendObject(o.buffer[:0], reduceEvent(event))
		o.stats.truncatedEvents++
	}

	o.buffer = append(o.buffer, '\n')

	if o.journal {
		if _, err := o.file.Write(o.buffer); err != nil {
			return errors.Wrap(err, "failed to write event to the journal")
		}

		o.stats.eventsWritten++
		return nil
	}

	if o.size > 0 && o.size+int64(len(o.buffer)) > o.maxSize {
		if err := o.rotate(); err != nil {
			return err
		}
	}

	if _, err := o.writer.Write(o.buffer); err != nil {
		return errors.Wrap(err, "failed to write event")
	}

	o.size += int64(len(o.buffer))
	o.stats.eventsWritten++
	return nil
}

// rotate renames the output file to .1 and starts a new one. Only one old file
// is kept, promtail follows the rename by inode and should be done with it long
// before the next rotation.
func (o *output) rotate() error {
	// sync only ever covers the current file, so the old one has to be on disk
	// before we move on. Otherwise a position saved later could cover events
	// that a crash takes out of events.json.1.
	if err := o.sync(); err != nil {
		return err
	}

	if err := o.file.Close(); err != nil {
		return errors.Wrap(err, "failed to close output before rotating")
	}

	if err := os.Rename(o.path, o.path+".1"); err != nil {
		return errors.Wrap(err, "failed to rotate output file")
	}

	return o.open()
}

// sync flushes buffered events and fsyncs the file. This has to happen before
// the position is saved, otherwise a crash could lose events that the position
// says were already written. Events written to the journal are already handed
// to journald, which syncs on its own schedule.
func (o *output) sync() error {
	if o.journal {
		return nil
	}

	if err := o.writer.Flush(); err != nil {
		return errors.Wrap(err, "failed to flush output")
	}

	if err := o.file.Sync(); err != nil {
		return errors.Wrap(err, "failed to sync output")
	}

	return nil
}

// pending is true while events are buffered and not written out yet.
func (o *output) pending() bool {
	return !o.journal && o.writer.Buffered() > 0
}

func (o *output) close() error {
	if o.journal {
		return nil
	}

	if err := o.sync(); err != nil {
		return err
	}

	return errors.Wrap(o.file.Close(), "failed to close output")
}
