package main

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMetrics(t *testing.T) {
	t.Run("serves the last snapshot", func(t *testing.T) {
		exporter := &metrics{}
		exporter.publish(snapshot{
			stats: stats{
				recordsRead:  5,
				positionLost: 1,
			},
			inflight: 2,
			lagBytes: 100,
		})
		exporter.publish(snapshot{
			stats: stats{
				recordsRead:  7,
				positionLost: 1,
			},
			inflight: 3,
			lagBytes: 0,
		})

		err := testutil.CollectAndCompare(
			exporter, strings.NewReader(`
# HELP auditd_json_records_read_total Lines read from the audit log.
# TYPE auditd_json_records_read_total counter
auditd_json_records_read_total 7
# HELP auditd_json_position_lost_total Times the saved position was not in any audit log, or was lost after a rotation.
# TYPE auditd_json_position_lost_total counter
auditd_json_position_lost_total 1
# HELP auditd_json_inflight_events Events that are still waiting for more records.
# TYPE auditd_json_inflight_events gauge
auditd_json_inflight_events 3
# HELP auditd_json_lag_bytes Bytes of the audit log file being read that have not been read yet.
# TYPE auditd_json_lag_bytes gauge
auditd_json_lag_bytes 0
`),
			"auditd_json_records_read_total",
			"auditd_json_position_lost_total",
			"auditd_json_inflight_events",
			"auditd_json_lag_bytes",
		)
		assert.NoError(t, err, "should serve the latest snapshot")
		assert.Equal(t, len(exported), testutil.CollectAndCount(exporter), "should serve every metric")
	})

	t.Run("server", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err, "must listen")
		exporter := &metrics{}
		exporter.publish(snapshot{
			stats: stats{
				eventsWritten: 3,
			},
		})
		stop := serveMetrics(slog.New(slog.NewTextHandler(io.Discard, nil)), listener, exporter)

		client := &http.Client{Timeout: 5 * time.Second}
		url := "http://" + listener.Addr().String() + "/metrics"
		response, err := client.Get(url)
		require.NoError(t, err, "must scrape")
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		require.NoError(t, err, "must read the scrape")
		assert.Equal(t, http.StatusOK, response.StatusCode, "should serve metrics")
		assert.Contains(t, string(body), "auditd_json_events_written_total 3\n", "should serve our metrics")
		assert.Contains(t, string(body), "go_gc_gomemlimit_bytes", "should serve the Go runtime metrics")
		assert.Contains(t, string(body), "process_resident_memory_bytes", "should serve the process metrics")

		stop()
		_, err = client.Get(url)
		assert.Error(t, err, "should stop serving")
	})
}
