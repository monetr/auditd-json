package main

import (
	"time"
)

// arrayTypes are record types the kernel writes more than once per event.
var arrayTypes = map[string]bool{
	"PATH":    true,
	"OBJ_PID": true,
}

// buildEvent turns every record of one event into a single JSON object. The top
// level holds what queries filter on and then each record type gets its own
// object keyed by its type. dropped is how many EXECVE records were only
// counted, see maxExecveSize.
func buildEvent(records []*record, dropped int, late bool, stats *stats) *object {
	first := records[0]
	truncated := dropped > 0
	kind := first.kind
	var key string
	body := &object{}
	var extra []*object
	execveDone := false

	for _, item := range records {
		switch item.kind {
		case "EOE":
			continue
		case "SYSCALL":
			kind = "SYSCALL"
		}

		if item.kind == "EXECVE" {
			if execveDone {
				continue
			}

			execveDone = true
			var execve []*record
			for _, other := range records {
				if other.kind == "EXECVE" {
					execve = append(execve, other)
				}
			}

			body.set("EXECVE", execveObject(execve, &truncated))
			continue
		}

		value := recordObject(item, &truncated)
		if key == "" {
			// A record can have key={ ... } which makes it an object, only a
			// string is a rule key.
			if found, ok := value.get("key"); ok {
				if found, ok := found.(string); ok && found != "(null)" {
					key = found
				}
			}
		}

		if arrayTypes[item.kind] {
			found := false
			for i := range body.members {
				if body.members[i].key == item.kind {
					body.members[i].value = append(
						body.members[i].value.([]*object),
						value,
					)
					found = true
					break
				}
			}

			if !found {
				body.set(item.kind, []*object{value})
			}

			continue
		}

		if body.has(item.kind) {
			typed := &object{}
			typed.set("type", item.kind)
			typed.members = append(typed.members, value.members...)
			extra = append(extra, typed)
			stats.extraRecords++
			continue
		}

		body.set(item.kind, value)
	}

	result := &object{}
	result.set("id", first.id)
	result.set(
		"time",
		time.UnixMilli(first.seconds*1000+first.millis).
			UTC().
			Format("2006-01-02T15:04:05.000Z"),
	)
	result.set("serial", first.serial)
	if first.node != "" {
		result.set("node", first.node)
	}

	result.set("type", kind)
	if key != "" {
		result.set("key", key)
	}

	result.set("records", len(records)+dropped)
	if late {
		result.set("late", true)
	}

	if truncated {
		result.set("truncated", true)
	}

	result.members = append(result.members, body.members...)
	if len(extra) > 0 {
		result.set("extra", extra)
	}

	return result
}

// errorEvent is written for a line that could not be parsed, lines are never
// dropped.
func errorEvent(line string, err error) *object {
	raw, _ := capString(line, maxStringSize)
	// The error can quote part of the line, like a broken audit Id.
	message, _ := capString(err.Error(), 1024)
	result := &object{}
	result.set("error", message)
	result.set("raw", raw)
	return result
}

// filePosition is where a line starts in the audit log.
type filePosition struct {
	inode  uint64
	offset int64
}

type pendingEvent struct {
	id       string
	records  []*record
	start    filePosition
	lastSeen time.Time
	lastLine uint64
	// size is the memory of every record in records added up.
	size int
	// execveSize is the length of the EXECVE lines in records, dropped is how
	// many more EXECVE records there were past maxExecveSize.
	execveSize int
	dropped    int
	flushed    bool
}

// maxExecveSize is how many bytes of EXECVE lines an event keeps. The kernel
// logs every argument of a command line, which can be megabytes from one exec,
// while the event shows at most maxArgvSize of them. Past this the records are
// only counted, otherwise one exec could use more memory than the service is
// allowed.
const maxExecveSize = 4 * maxArgvSize

// grouper collects records into events by their audit Id. auditd does not write
// EOE records to the log file so an event is written once it has been quiet for
// long enough, see flushStale.
type grouper struct {
	idleFlush        time.Duration
	flushDistance    uint64
	maxInflight      int
	maxInflightBytes int
	pendingBytes     int
	pending          map[string]*pendingEvent
	// order has every pending event in the order it was created. Since the log is
	// read front to back the first one still pending also has the oldest start
	// position.
	order   []*pendingEvent
	written *recentIds
	emit    func(event *object) error
	stats   *stats
}

func newGrouper(
	idleFlush time.Duration,
	flushDistance uint64,
	maxInflight int,
	maxInflightBytes int,
	emit func(event *object) error,
	stats *stats,
) *grouper {
	return &grouper{
		idleFlush:        idleFlush,
		flushDistance:    flushDistance,
		maxInflight:      maxInflight,
		maxInflightBytes: maxInflightBytes,
		pending:          map[string]*pendingEvent{},
		written:          newRecentIds(50000),
		emit:             emit,
		stats:            stats,
	}
}

// add takes one record, line is the number of lines read so far and is used for
// flushing while reading a backlog.
func (g *grouper) add(
	item *record,
	start filePosition,
	line uint64,
	now time.Time,
) error {
	if event, ok := g.pending[item.id]; ok &&
		item.kind == "EXECVE" &&
		event.execveSize >= maxExecveSize {
		event.dropped++
		event.lastSeen = now
		event.lastLine = line
		return nil
	}

	// Anyone who can exec can make huge EXECVE records, so the oldest events get
	// written early to keep what we hold under maxInflightBytes. The event this
	// record belongs to is kept whole, maxExecveSize caps how big one gets.
	size := item.memory()
	for g.pendingBytes+size > g.maxInflightBytes {
		oldest := g.oldest(item.id)
		if oldest == nil {
			break
		}

		g.stats.forcedFlushes++
		if err := g.flush(oldest); err != nil {
			return err
		}
	}

	event, ok := g.pending[item.id]
	if !ok {
		// If we already wrote this event then the record is late. It still gets
		// written on its own so nothing is lost, and the counter tells us if
		// --idle-flush is too short.
		if g.written.has(item.id) {
			g.stats.lateRecords++
			return g.emit(buildEvent([]*record{item}, 0, true, g.stats))
		}

		if len(g.pending) > 0 && len(g.pending) >= g.maxInflight {
			g.stats.forcedFlushes++
			if err := g.flush(g.oldest("")); err != nil {
				return err
			}
		}

		event = &pendingEvent{
			id:    item.id,
			start: start,
		}
		g.pending[item.id] = event
		g.order = append(g.order, event)
	}

	event.records = append(event.records, item)
	event.size += size
	g.pendingBytes += size
	if item.kind == "EXECVE" {
		event.execveSize += len(item.line)
	}

	event.lastSeen = now
	event.lastLine = line

	if item.kind == "EOE" {
		return g.flush(event)
	}

	return nil
}

// flushStale writes events that are probably complete. At the end of the file
// that is anything that has not gotten a record for idleFlush. While catching
// up on a backlog the clock means nothing, thousands of lines can be read in a
// millisecond, so then it is anything that has not gotten a record in the last
// flushDistance lines.
func (g *grouper) flushStale(now time.Time, line uint64, atEnd bool) error {
	for _, event := range g.order {
		if event.flushed {
			continue
		}

		stale := false
		if atEnd && now.Sub(event.lastSeen) >= g.idleFlush {
			stale = true
		}

		if line-event.lastLine >= g.flushDistance {
			stale = true
		}

		if stale {
			if err := g.flush(event); err != nil {
				return err
			}
		}
	}

	g.compact()
	return nil
}

func (g *grouper) flushAll() error {
	for _, event := range g.order {
		if event.flushed {
			continue
		}

		if err := g.flush(event); err != nil {
			return err
		}
	}

	g.compact()
	return nil
}

// oldest returns the event that has been pending the longest, other than the
// one with the Id except.
func (g *grouper) oldest(except string) *pendingEvent {
	for _, event := range g.order {
		if !event.flushed && event.id != except {
			return event
		}
	}

	return nil
}

func (g *grouper) flush(event *pendingEvent) error {
	event.flushed = true
	delete(g.pending, event.id)
	g.pendingBytes -= event.size
	g.written.add(event.id)
	return g.emit(buildEvent(event.records, event.dropped, false, g.stats))
}

// oldestStart is where reading has to start again after a restart so no
// pending event is lost.
func (g *grouper) oldestStart() (filePosition, bool) {
	if oldest := g.oldest(""); oldest != nil {
		return oldest.start, true
	}

	return filePosition{}, false
}

func (g *grouper) compact() {
	kept := g.order[:0]
	for _, event := range g.order {
		if !event.flushed {
			kept = append(kept, event)
		}
	}

	clear(g.order[len(kept):])
	g.order = kept
}

// recentIds remembers the last size Ids that were written.
type recentIds struct {
	ids  map[string]struct{}
	ring []string
	next int
}

func newRecentIds(size int) *recentIds {
	return &recentIds{
		ids:  make(map[string]struct{}, size),
		ring: make([]string, size),
	}
}

func (r *recentIds) add(id string) {
	if old := r.ring[r.next]; old != "" {
		delete(r.ids, old)
	}

	r.ring[r.next] = id
	r.ids[id] = struct{}{}
	r.next = (r.next + 1) % len(r.ring)
}

func (r *recentIds) has(id string) bool {
	_, ok := r.ids[id]
	return ok
}
