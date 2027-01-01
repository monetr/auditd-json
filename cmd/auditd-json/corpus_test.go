package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var update = flag.Bool("update", false, "Rewrite the expected output in testdata/corpus")

// TestCorpus runs real audit logs from monetr's nodes through the whole
// service and compares what it writes with testdata/corpus/<node>.json. Run
// with -update to rewrite those after an intended change to the output.
func TestCorpus(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	logs, err := filepath.Glob(filepath.Join("testdata", "corpus", "*.log"))
	require.NoError(t, err, "must list the corpus")
	require.NotEmpty(t, logs, "must have a corpus")

	for _, log := range logs {
		name := strings.TrimSuffix(filepath.Base(log), ".log")
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(log)
			require.NoError(t, err, "must read the corpus")
			files := newRunFiles(t)
			require.NoError(t, os.WriteFile(files.input, data, 0o600), "must write the audit log")

			stop := StartRun(t, files, 10*time.Millisecond)
			require.Eventually(t, func() bool {
				saved, err := loadPosition(files.position)
				return err == nil && saved != nil && saved.offset == int64(len(data))
			}, 10*time.Second, 50*time.Millisecond, "must write every event")
			require.NoError(t, stop(), "must stop cleanly")

			output, err := os.ReadFile(files.output)
			require.NoError(t, err, "must read the output")

			lines := bytes.Count(data, []byte("\n"))
			records := 0
			for line := range bytes.SplitSeq(bytes.TrimSuffix(output, []byte("\n")), []byte("\n")) {
				require.True(t, utf8.Valid(line), "must be valid utf-8: %s", line)
				var event map[string]any
				require.NoError(t, json.Unmarshal(line, &event), "must be valid json: %s", line)
				assert.NotContains(t, event, "error", "should parse every line: %s", line)
				assert.NotContains(t, event, "late", "should not split events: %s", line)
				records += int(event["records"].(float64))

				for _, kind := range []string{"EXECVE", "PROCTITLE"} {
					record, ok := event[kind].(map[string]any)
					if !ok {
						continue
					}

					assert.NotContains(t, record, "argv_incomplete", "should have every argument: %s", line)
					var argv []string
					for _, arg := range record["argv"].([]any) {
						argv = append(argv, arg.(string))
					}

					pasted, err := BashArgv(record["cmdline"].(string))
					require.NoError(t, err, "must run bash")
					assert.Equal(t, argv, pasted, "cmdline should paste back into bash as argv")
				}
			}

			assert.Equal(t, lines, records, "every line should end up in exactly one event")

			expected := filepath.Join("testdata", "corpus", name+".json")
			if *update {
				require.NoError(t, os.WriteFile(expected, output, 0o600), "must update the expected output")
			}

			want, err := os.ReadFile(expected)
			require.NoError(t, err, "must read the expected output, run with -update to create it")
			assert.Equal(t, string(want), string(output), "should write the same events")
		})
	}
}
