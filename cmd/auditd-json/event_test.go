package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildEvent(t *testing.T) {
	t.Run("execve", func(t *testing.T) {
		lines := []string{
			`type=SYSCALL msg=audit(1798779962.435:132552): arch=c000003e syscall=59 success=yes items=2 comm="iptables" key="rule_exec"` + "\x1d" + `ARCH=x86_64 SYSCALL=execve`,
			`type=EXECVE msg=audit(1798779962.435:132552): argc=3 a0="iptables" a1="-w" a2="5"`,
			`type=PATH msg=audit(1798779962.435:132552): item=0 name="/usr/sbin/iptables"` + "\x1d" + `OUID="root"`,
			`type=PATH msg=audit(1798779962.435:132552): item=1 name="/lib64/ld-linux-x86-64.so.2"`,
			`type=PROCTITLE msg=audit(1798779962.435:132552): proctitle=69707461626C6573002D770035`,
		}
		var records []*record
		for _, line := range lines {
			item, err := parseRecord(line)
			require.NoError(t, err, "must parse record")
			records = append(records, item)
		}

		result := string(
			appendObject(nil, buildEvent(records, 0, false, &stats{})),
		)
		expected := `{"id":"1798779962.435:132552","time":"2027-01-01T05:06:02.435Z","serial":"132552","type":"SYSCALL","key":"rule_exec","records":5,` +
			`"SYSCALL":{"arch":"c000003e","syscall":"59","success":"yes","items":"2","comm":"iptables","key":"rule_exec","ARCH":"x86_64","SYSCALL":"execve"},` +
			`"EXECVE":{"argc":"3","argv":["iptables","-w","5"],"cmdline":"iptables -w 5"},` +
			`"PATH":[{"item":"0","name":"/usr/sbin/iptables","OUID":"root"},{"item":"1","name":"/lib64/ld-linux-x86-64.so.2"}],` +
			`"PROCTITLE":{"argv":["iptables","-w","5"],"cmdline":"iptables -w 5"}}`
		assert.Equal(
			t,
			expected,
			result,
			"should group every record into one event",
		)
	})

	t.Run("netfilter before syscall", func(t *testing.T) {
		first, err := parseRecord(
			`type=NETFILTER_CFG msg=audit(1.2:3): table=nat:3349 family=2 comm="iptables-restor"`,
		)
		require.NoError(t, err, "must parse first record")
		second, err := parseRecord(
			`type=SYSCALL msg=audit(1.2:3): syscall=46 comm="iptables-restor"`,
		)
		require.NoError(t, err, "must parse second record")

		result := string(
			appendObject(
				nil,
				buildEvent([]*record{first, second}, 0, false, &stats{}),
			),
		)
		assert.Equal(
			t,
			`{"id":"1.2:3","time":"1970-01-01T00:00:01.002Z","serial":"3","type":"SYSCALL","records":2,"NETFILTER_CFG":{"table":"nat:3349","family":"2","comm":"iptables-restor"},"SYSCALL":{"syscall":"46","comm":"iptables-restor"}}`,
			result,
			"should use SYSCALL as the type even when it is not first",
		)
	})

	t.Run("repeated singular type", func(t *testing.T) {
		first, err := parseRecord(
			`type=AVC msg=audit(1.2:3): apparmor="DENIED" operation="open"`,
		)
		require.NoError(t, err, "must parse first record")
		second, err := parseRecord(
			`type=AVC msg=audit(1.2:3): apparmor="DENIED" operation="exec"`,
		)
		require.NoError(t, err, "must parse second record")

		counters := &stats{}
		result := string(
			appendObject(
				nil,
				buildEvent([]*record{first, second}, 0, false, counters),
			),
		)
		assert.Equal(
			t,
			`{"id":"1.2:3","time":"1970-01-01T00:00:01.002Z","serial":"3","type":"AVC","records":2,"AVC":{"apparmor":"DENIED","operation":"open"},"extra":[{"type":"AVC","apparmor":"DENIED","operation":"exec"}]}`,
			result,
			"should put the second one in extra",
		)
		assert.EqualValues(
			t,
			1,
			counters.extraRecords,
			"should count the extra record",
		)
	})

	t.Run("key that is not a string", func(t *testing.T) {
		// msg='...' comes from user space and its fields can have braces.
		item, err := parseRecord(
			`type=USER_CMD msg=audit(1.2:3): pid=1 msg='key={ a=b }'`,
		)
		require.NoError(t, err, "must parse record")

		result := string(
			appendObject(nil, buildEvent([]*record{item}, 0, false, &stats{})),
		)
		assert.Equal(
			t,
			`{"id":"1.2:3","time":"1970-01-01T00:00:01.002Z","serial":"3","type":"USER_CMD","records":1,"USER_CMD":{"pid":"1","key":{"a":"b"}}}`,
			result,
			"should leave the key off the top level",
		)
	})

	t.Run("node and late", func(t *testing.T) {
		item, err := parseRecord(
			`node=node-a type=BPF msg=audit(1.2:3): prog-id=1 op=LOAD`,
		)
		require.NoError(t, err, "must parse record")

		result := string(
			appendObject(nil, buildEvent([]*record{item}, 0, true, &stats{})),
		)
		assert.Equal(
			t,
			`{"id":"1.2:3","time":"1970-01-01T00:00:01.002Z","serial":"3","node":"node-a","type":"BPF","records":1,"late":true,"BPF":{"prog-id":"1","op":"LOAD"}}`,
			result,
			"should have the node and the late flag",
		)
	})
}

func TestGrouper(t *testing.T) {
	t.Run("interleaved events", func(t *testing.T) {
		var written []*object
		group := newGrouper(
			2*time.Second,
			5000,
			10000,
			16*1024*1024,
			func(event *object) error {
				written = append(written, event)
				return nil
			},
			&stats{},
		)
		now := time.Unix(100, 0)

		lines := []string{
			`type=SYSCALL msg=audit(1.0:1): syscall=59`,
			`type=USER_CMD msg=audit(1.0:2): pid=5`,
			`type=PROCTITLE msg=audit(1.0:1): proctitle="ls"`,
		}
		for i, line := range lines {
			item, err := parseRecord(line)
			require.NoError(t, err, "must parse record")
			err = group.add(item, filePosition{
				inode:  1,
				offset: int64(i * 100),
			}, uint64(i+1), now)
			assert.NoError(t, err, "should add record")
		}

		start, ok := group.oldestStart()
		assert.True(t, ok, "should have pending events")
		assert.EqualValues(
			t,
			0,
			start.offset,
			"should start at the first record of the oldest event",
		)

		err := group.flushStale(now.Add(time.Second), 3, true)
		assert.NoError(t, err, "should check for stale events")
		assert.Empty(
			t,
			written,
			"should not write events that are not idle yet",
		)

		err = group.flushStale(now.Add(2*time.Second), 3, true)
		assert.NoError(t, err, "should flush stale events")
		require.Len(t, written, 2, "should write both events")
		records, _ := written[0].get("records")
		assert.Equal(t, 2, records, "should group the first event's records")
		id, _ := written[1].get("id")
		assert.Equal(t, "1.0:2", id, "should write the second event")

		_, ok = group.oldestStart()
		assert.False(t, ok, "should have nothing pending")
	})

	t.Run("distance flush on a backlog", func(t *testing.T) {
		var written []*object
		group := newGrouper(
			2*time.Second,
			10,
			10000,
			16*1024*1024,
			func(event *object) error {
				written = append(written, event)
				return nil
			},
			&stats{},
		)
		now := time.Unix(100, 0)

		item, err := parseRecord(`type=BPF msg=audit(1.0:1): prog-id=1`)
		require.NoError(t, err, "must parse record")
		assert.NoError(
			t,
			group.add(item, filePosition{}, 1, now),
			"should add record",
		)

		assert.NoError(
			t,
			group.flushStale(now, 10, false),
			"should check for stale events",
		)
		assert.Empty(t, written, "should not flush before the distance")

		assert.NoError(
			t,
			group.flushStale(now, 11, false),
			"should check for stale events",
		)
		assert.Len(t, written, 1, "should flush once the distance is reached")
	})

	t.Run("forced flush at the cap", func(t *testing.T) {
		var written []*object
		counters := &stats{}
		group := newGrouper(
			2*time.Second,
			5000,
			2,
			16*1024*1024,
			func(event *object) error {
				written = append(written, event)
				return nil
			},
			counters,
		)
		now := time.Unix(100, 0)

		for i, line := range []string{
			`type=BPF msg=audit(1.0:1): prog-id=1`,
			`type=BPF msg=audit(1.0:2): prog-id=2`,
			`type=BPF msg=audit(1.0:3): prog-id=3`,
		} {
			item, err := parseRecord(line)
			require.NoError(t, err, "must parse record")
			assert.NoError(
				t,
				group.add(item, filePosition{}, uint64(i), now),
				"should add record",
			)
		}

		require.Len(t, written, 1, "should force out one event")
		id, _ := written[0].get("id")
		assert.Equal(t, "1.0:1", id, "should force out the oldest event")
		assert.EqualValues(
			t,
			1,
			counters.forcedFlushes,
			"should count the forced flush",
		)
	})

	t.Run("forced flush at the byte cap", func(t *testing.T) {
		var items []*record
		for _, line := range []string{
			`type=BPF msg=audit(1.0:1): prog-id=1`,
			`type=BPF msg=audit(1.0:1): prog-id=2`,
			`type=BPF msg=audit(1.0:2): prog-id=3`,
		} {
			item, err := parseRecord(line)
			require.NoError(t, err, "must parse record")
			items = append(items, item)
		}

		var written []*object
		counters := &stats{}
		// Only two of the records fit.
		group := newGrouper(
			2*time.Second,
			5000,
			10000,
			items[0].memory()+items[1].memory(),
			func(event *object) error {
				written = append(written, event)
				return nil
			},
			counters,
		)
		now := time.Unix(100, 0)

		for i, item := range items {
			assert.NoError(
				t,
				group.add(item, filePosition{}, uint64(i), now),
				"should add record",
			)
		}

		require.Len(t, written, 1, "should force out one event")
		records, _ := written[0].get("records")
		assert.Equal(
			t,
			2,
			records,
			"should force out the oldest event with both of its records",
		)
		assert.EqualValues(
			t,
			1,
			counters.forcedFlushes,
			"should count the forced flush",
		)
		assert.Equal(
			t,
			items[2].memory(),
			group.pendingBytes,
			"should only hold the last record",
		)
	})

	t.Run("records count their parsed fields", func(t *testing.T) {
		// One character arguments are a few bytes of line each but a whole
		// parsed field in memory.
		var args strings.Builder
		for i := range 100 {
			fmt.Fprintf(&args, ` a%d="x"`, i)
		}

		var items []*record
		for _, id := range []string{"1.0:1", "1.0:2"} {
			item, err := parseRecord(`type=EXECVE msg=audit(` + id + `): argc=100` + args.String())
			require.NoError(t, err, "must parse record")
			items = append(items, item)
		}

		var written []*object
		counters := &stats{}
		// Both lines fit three times over, their fields don't.
		group := newGrouper(
			2*time.Second,
			5000,
			10000,
			3*(len(items[0].line)+len(items[1].line)),
			func(event *object) error {
				written = append(written, event)
				return nil
			},
			counters,
		)
		now := time.Unix(100, 0)

		for i, item := range items {
			assert.NoError(
				t,
				group.add(item, filePosition{}, uint64(i), now),
				"should add record",
			)
		}

		require.Len(t, written, 1, "should force out the first event")
		id, _ := written[0].get("id")
		assert.Equal(t, "1.0:1", id, "should force out the oldest event")
		assert.EqualValues(t, 1, counters.forcedFlushes, "should count the forced flush")
	})

	t.Run("exec with more arguments than an event shows", func(t *testing.T) {
		var written []*object
		group := newGrouper(
			2*time.Second,
			5000,
			10000,
			16*1024*1024,
			func(event *object) error {
				written = append(written, event)
				return nil
			},
			&stats{},
		)
		now := time.Unix(100, 0)

		syscall, err := parseRecord(`type=SYSCALL msg=audit(1.0:1): syscall=59`)
		require.NoError(t, err, "must parse record")
		require.NoError(t, group.add(syscall, filePosition{}, 0, now), "must add record")

		// The kernel splits the arguments over records of about 7500 bytes.
		var args strings.Builder
		for i := range 1000 {
			fmt.Fprintf(&args, ` a%d="x"`, i)
		}

		// A fixed count, so a much larger maxExecveSize fails this test instead
		// of making it hold millions of records.
		count := 40
		require.Greater(t, count*args.Len(), maxExecveSize, "must send more EXECVE than an event keeps")
		for i := range count {
			item, err := parseRecord(`type=EXECVE msg=audit(1.0:1): argc=1000000` + args.String())
			require.NoError(t, err, "must parse record")
			require.NoError(t, group.add(item, filePosition{}, uint64(i+1), now), "must add record")
		}

		event := group.pending["1.0:1"]
		require.NotNil(t, event, "must still hold the event")
		assert.Less(
			t,
			event.execveSize,
			maxExecveSize+args.Len()+64,
			"should stop keeping EXECVE records past maxExecveSize",
		)

		require.NoError(t, group.flushAll(), "must flush")
		require.Len(t, written, 1, "should write one event")
		records, _ := written[0].get("records")
		assert.Equal(t, count+1, records, "should still count every record")
		truncated, _ := written[0].get("truncated")
		assert.Equal(t, true, truncated, "should say the event was cut")
	})

	t.Run("one event over the byte cap", func(t *testing.T) {
		var items []*record
		for _, line := range []string{
			`type=BPF msg=audit(1.0:1): prog-id=1`,
			`type=BPF msg=audit(1.0:1): prog-id=2`,
			`type=BPF msg=audit(1.0:1): prog-id=3`,
		} {
			item, err := parseRecord(line)
			require.NoError(t, err, "must parse record")
			items = append(items, item)
		}

		var written []*object
		counters := &stats{}
		group := newGrouper(
			2*time.Second,
			5000,
			10000,
			items[0].memory()+items[1].memory(),
			func(event *object) error {
				written = append(written, event)
				return nil
			},
			counters,
		)
		now := time.Unix(100, 0)

		for i, item := range items {
			assert.NoError(
				t,
				group.add(item, filePosition{}, uint64(i), now),
				"should add record",
			)
		}

		assert.Empty(t, written, "should not split the event")
		assert.Zero(t, counters.forcedFlushes, "should not force anything out")
		assert.NoError(t, group.flushAll(), "should flush everything")
		require.Len(t, written, 1, "should write the event")
		records, _ := written[0].get("records")
		assert.Equal(t, 3, records, "should keep every record together")
	})

	t.Run("late record", func(t *testing.T) {
		var written []*object
		counters := &stats{}
		group := newGrouper(
			2*time.Second,
			5000,
			10000,
			16*1024*1024,
			func(event *object) error {
				written = append(written, event)
				return nil
			},
			counters,
		)
		now := time.Unix(100, 0)

		item, err := parseRecord(`type=SYSCALL msg=audit(1.0:1): syscall=59`)
		require.NoError(t, err, "must parse record")
		assert.NoError(
			t,
			group.add(item, filePosition{}, 1, now),
			"should add record",
		)
		assert.NoError(
			t,
			group.flushStale(now.Add(3*time.Second), 1, true),
			"should flush",
		)

		item, err = parseRecord(
			`type=PROCTITLE msg=audit(1.0:1): proctitle="ls"`,
		)
		require.NoError(t, err, "must parse record")
		assert.NoError(
			t,
			group.add(item, filePosition{}, 2, now.Add(3*time.Second)),
			"should add late record",
		)

		require.Len(t, written, 2, "should write the late record right away")
		late, _ := written[1].get("late")
		assert.Equal(t, true, late, "should mark it late")
		assert.EqualValues(
			t,
			1,
			counters.lateRecords,
			"should count the late record",
		)
		_, ok := group.oldestStart()
		assert.False(t, ok, "should not keep the late record pending")
	})

	t.Run("eoe", func(t *testing.T) {
		var written []*object
		group := newGrouper(
			2*time.Second,
			5000,
			10000,
			16*1024*1024,
			func(event *object) error {
				written = append(written, event)
				return nil
			},
			&stats{},
		)
		now := time.Unix(100, 0)

		for i, line := range []string{
			`type=SYSCALL msg=audit(1.0:1): syscall=59`,
			`type=EOE msg=audit(1.0:1): `,
		} {
			item, err := parseRecord(line)
			require.NoError(t, err, "must parse record")
			assert.NoError(
				t,
				group.add(item, filePosition{}, uint64(i), now),
				"should add record",
			)
		}

		require.Len(t, written, 1, "should write the event on EOE")
		assert.Equal(
			t,
			`{"id":"1.0:1","time":"1970-01-01T00:00:01.000Z","serial":"1","type":"SYSCALL","records":2,"SYSCALL":{"syscall":"59"}}`,
			string(appendObject(nil, written[0])),
			"should count EOE but not write it",
		)
	})

	t.Run("shutdown", func(t *testing.T) {
		var written []*object
		group := newGrouper(
			2*time.Second,
			5000,
			10000,
			16*1024*1024,
			func(event *object) error {
				written = append(written, event)
				return nil
			},
			&stats{},
		)
		now := time.Unix(100, 0)

		item, err := parseRecord(`type=SYSCALL msg=audit(1.0:1): syscall=59`)
		require.NoError(t, err, "must parse record")
		assert.NoError(
			t,
			group.add(item, filePosition{}, 1, now),
			"should add record",
		)
		assert.NoError(t, group.flushAll(), "should flush everything")
		assert.Len(t, written, 1, "should write the pending event")
	})
}
