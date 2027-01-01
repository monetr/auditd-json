package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppendString(t *testing.T) {
	t.Run("no html escaping", func(t *testing.T) {
		result := string(appendString(nil, `sh -c "cat <a >b 2>&1"`))
		assert.Equal(
			t,
			`"sh -c \"cat <a >b 2>&1\""`,
			result,
			"should leave < > and & alone",
		)
	})

	t.Run("control characters", func(t *testing.T) {
		result := string(appendString(nil, "a\tb\nc\r\x1b[0m\x7f\u0085"))
		assert.Equal(
			t,
			`"a\tb\nc\r\u001b[0m\u007f\u0085"`,
			result,
			"should escape control characters",
		)
	})

	t.Run("invalid utf8", func(t *testing.T) {
		result := appendString(nil, "a\xffb")
		assert.Equal(
			t,
			`"a\\xffb"`,
			string(result),
			"should write the bad byte as text",
		)
		assert.True(t, json.Valid(result), "should be valid json")
	})

	t.Run("unicode", func(t *testing.T) {
		result := string(appendString(nil, "héllo \u2028"))
		assert.Equal(
			t,
			"\"héllo \u2028\"",
			result,
			"should keep valid unicode as is",
		)
	})
}

func TestOutput(t *testing.T) {
	t.Run("rotation", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "events.json")
		counters := &stats{}
		out, err := openOutput(path, 40, counters)
		require.NoError(t, err, "must open output")

		event := &object{}
		event.set("id", "1.0:1")
		event.set("pad", strings.Repeat("a", 10))
		assert.NoError(t, out.write(event), "should write first event")
		assert.NoError(t, out.write(event), "should write second event")
		assert.NoError(t, out.close(), "should close output")

		rotated, err := os.ReadFile(path + ".1")
		assert.NoError(t, err, "should have rotated the first file")
		assert.Equal(
			t,
			`{"id":"1.0:1","pad":"aaaaaaaaaa"}`+"\n",
			string(rotated),
			"should have the first event in the old file",
		)
		current, err := os.ReadFile(path)
		assert.NoError(t, err, "should have a new file")
		assert.Equal(
			t,
			`{"id":"1.0:1","pad":"aaaaaaaaaa"}`+"\n",
			string(current),
			"should have the second event in the new file",
		)
		assert.EqualValues(
			t,
			2,
			counters.eventsWritten,
			"should count both events",
		)
	})

	t.Run("appends to an existing file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "events.json")
		require.NoError(
			t,
			os.WriteFile(path, []byte("{}\n"), 0600),
			"must write existing file",
		)
		out, err := openOutput(path, 1024, &stats{})
		require.NoError(t, err, "must open output")

		event := &object{}
		event.set("id", "1.0:1")
		assert.NoError(t, out.write(event), "should write event")
		assert.NoError(t, out.close(), "should close output")

		result, err := os.ReadFile(path)
		assert.NoError(t, err, "should read output")
		assert.Equal(
			t,
			"{}\n{\"id\":\"1.0:1\"}\n",
			string(result),
			"should append after the existing event",
		)
	})

	t.Run("event too large", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "events.json")
		counters := &stats{}
		out, err := openOutput(path, 1024*1024, counters)
		require.NoError(t, err, "must open output")

		syscall := &object{}
		syscall.set("comm", strings.Repeat("a", maxEventSize))
		event := &object{}
		event.set("id", "1.0:1")
		event.set("records", 1)
		event.set("SYSCALL", syscall)
		assert.NoError(t, out.write(event), "should write event")
		assert.NoError(t, out.close(), "should close output")

		result, err := os.ReadFile(path)
		assert.NoError(t, err, "should read output")
		assert.Equal(
			t,
			`{"id":"1.0:1","records":1,"truncated":true,"error":"event is too large, records were dropped"}`+"\n",
			string(result),
			"should keep only the top level fields",
		)
		assert.EqualValues(
			t,
			1,
			counters.truncatedEvents,
			"should count the truncated event",
		)
	})
}
