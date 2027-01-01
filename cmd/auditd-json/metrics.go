package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// snapshot is what a scrape sees. The main loop publishes one about once a
// second, so scrapes never touch the loop's own state.
type snapshot struct {
	stats
	inflight      int
	inflightBytes int
	lagBytes      int64
}

type metric struct {
	desc  *prometheus.Desc
	kind  prometheus.ValueType
	value func(*snapshot) float64
}

func counter(name, help string, value func(*snapshot) uint64) metric {
	return metric{
		desc: prometheus.NewDesc(name, help, nil, nil),
		kind: prometheus.CounterValue,
		value: func(s *snapshot) float64 {
			return float64(value(s))
		},
	}
}

func gauge(name, help string, value func(*snapshot) float64) metric {
	return metric{
		desc:  prometheus.NewDesc(name, help, nil, nil),
		kind:  prometheus.GaugeValue,
		value: value,
	}
}

var exported = []metric{
	counter(
		"auditd_json_records_read_total",
		"Lines read from the audit log.",
		func(s *snapshot) uint64 { return s.recordsRead },
	),
	counter(
		"auditd_json_events_written_total",
		"Events written to the output.",
		func(s *snapshot) uint64 { return s.eventsWritten },
	),
	counter(
		"auditd_json_parse_errors_total",
		"Lines that could not be parsed and were written as error events.",
		func(s *snapshot) uint64 { return s.parseErrors },
	),
	counter(
		"auditd_json_late_records_total",
		"Records that showed up after their event was already written.",
		func(s *snapshot) uint64 { return s.lateRecords },
	),
	counter(
		"auditd_json_forced_flushes_total",
		"Events written early because too many events or bytes were in flight.",
		func(s *snapshot) uint64 { return s.forcedFlushes },
	),
	counter(
		"auditd_json_extra_records_total",
		"Records put under extra because their event already had that type.",
		func(s *snapshot) uint64 { return s.extraRecords },
	),
	counter(
		"auditd_json_truncated_events_total",
		"Events cut down to fit under the maximum event size.",
		func(s *snapshot) uint64 { return s.truncatedEvents },
	),
	counter(
		"auditd_json_input_truncations_total",
		"Times the audit log was truncated and read again from the start.",
		func(s *snapshot) uint64 { return s.truncations },
	),
	counter(
		"auditd_json_position_lost_total",
		"Times the saved position was not in any audit log, or was lost after a rotation.",
		func(s *snapshot) uint64 { return s.positionLost },
	),
	gauge(
		"auditd_json_inflight_events",
		"Events that are still waiting for more records.",
		func(s *snapshot) float64 { return float64(s.inflight) },
	),
	gauge(
		"auditd_json_inflight_bytes",
		"Bytes of audit log lines held by the events in flight.",
		func(s *snapshot) float64 { return float64(s.inflightBytes) },
	),
	gauge(
		"auditd_json_lag_bytes",
		"Bytes of the audit log file being read that have not been read yet.",
		func(s *snapshot) float64 { return float64(s.lagBytes) },
	),
}

type metrics struct {
	lock    sync.Mutex
	current snapshot
}

func (m *metrics) publish(current snapshot) {
	m.lock.Lock()
	m.current = current
	m.lock.Unlock()
}

func (m *metrics) Describe(descs chan<- *prometheus.Desc) {
	for _, item := range exported {
		descs <- item.desc
	}
}

func (m *metrics) Collect(values chan<- prometheus.Metric) {
	m.lock.Lock()
	current := m.current
	m.lock.Unlock()

	for _, item := range exported {
		values <- prometheus.MustNewConstMetric(
			item.desc,
			item.kind,
			item.value(&current),
		)
	}
}

// serveMetrics serves /metrics on listener until stop is called. A failing
// metrics server is logged and left alone, it must never stop events from
// being written.
func serveMetrics(
	log *slog.Logger,
	listener net.Listener,
	m *metrics,
) (stop func()) {
	registry := prometheus.NewRegistry()
	registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m,
	)

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	server := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}

	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Error("metrics server failed", "err", err)
		}
	}()

	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		if err := server.Shutdown(ctx); err != nil {
			log.Warn("failed to stop the metrics server", "err", err)
		}
	}
}
