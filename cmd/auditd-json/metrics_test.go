package main

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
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
}
