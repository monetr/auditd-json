package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRecordObject(t *testing.T) {
	t.Run("sudo command", func(t *testing.T) {
		item, err := parseRecord(
			`type=USER_CMD msg=audit(1798782053.770:139343): pid=1067766 uid=1000 msg='cwd="/home/deploy" cmd=2F62696E2F7368202D63206563686F2022612062222031323E2631 exe="/usr/bin/sudo" terminal=? res=success'` + "\x1d" + `UID="deploy" AUID="deploy"`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(appendObject(nil, recordObject(item, &truncated)))
		assert.Equal(
			t,
			`{"pid":"1067766","uid":"1000","cwd":"/home/deploy","cmd":"/bin/sh -c echo \"a b\" 12>&1","exe":"/usr/bin/sudo","terminal":"?","res":"success","UID":"deploy","AUID":"deploy"}`,
			result,
			"should decode the hex cmd",
		)
		assert.False(t, truncated, "should not be truncated")
	})

	t.Run("pointers are not decoded", func(t *testing.T) {
		item, err := parseRecord(
			`type=SYSCALL msg=audit(1.2:3): a0=98986e8faa0 a1=deadbeef mode=0100755 comm="ls"`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(appendObject(nil, recordObject(item, &truncated)))
		assert.Equal(
			t,
			`{"a0":"98986e8faa0","a1":"deadbeef","mode":"0100755","comm":"ls"}`,
			result,
			"should only decode escaped fields",
		)
	})

	t.Run("hex comm with an escape sequence", func(t *testing.T) {
		item, err := parseRecord(
			`type=SYSCALL msg=audit(1.2:3): comm=1B5B33316D6576696C`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(appendObject(nil, recordObject(item, &truncated)))
		assert.Equal(
			t,
			`{"comm":"\u001b[31mevil"}`,
			result,
			"should escape the control character",
		)
	})

	t.Run("invalid utf8", func(t *testing.T) {
		item, err := parseRecord(
			`type=PATH msg=audit(1.2:3): name=2F746D702FFF61`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(appendObject(nil, recordObject(item, &truncated)))
		assert.Equal(
			t,
			`{"name":"/tmp/\\xffa","name_hex":"2F746D702FFF61"}`,
			result,
			"should write the bad byte as text and keep the hex",
		)
	})

	t.Run("null and unknown values stay", func(t *testing.T) {
		item, err := parseRecord(
			`type=SYSCALL msg=audit(1.2:3): comm=(null) exe=? key=(null)`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(appendObject(nil, recordObject(item, &truncated)))
		assert.Equal(
			t,
			`{"comm":"(null)","exe":"?","key":"(null)"}`,
			result,
			"should leave values that are not hex",
		)
	})

	t.Run("multiple keys", func(t *testing.T) {
		// rule_tmp 0x01 rule_exec
		item, err := parseRecord(
			`type=SYSCALL msg=audit(1.2:3): key=72756C655F746D700172756C655F65786563`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(appendObject(nil, recordObject(item, &truncated)))
		assert.Equal(
			t,
			`{"key":"rule_tmp,rule_exec"}`,
			result,
			"should join the keys with a comma",
		)
	})

	t.Run("proctitle", func(t *testing.T) {
		item, err := parseRecord(
			`type=PROCTITLE msg=audit(1798782842.434:140722): proctitle=69707461626C6573002D770035002D530053414D504C452D434841494E2D43414E415259002D74006D616E676C65`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(appendObject(nil, recordObject(item, &truncated)))
		assert.Equal(
			t,
			`{"argv":["iptables","-w","5","-S","SAMPLE-CHAIN-CANARY","-t","mangle"],"cmdline":"iptables -w 5 -S SAMPLE-CHAIN-CANARY -t mangle"}`,
			result,
			"should split proctitle into arguments",
		)
	})

	t.Run("proctitle with an empty first argument", func(t *testing.T) {
		item, err := parseRecord(
			`type=PROCTITLE msg=audit(1.2:3): proctitle=00726D002D7266002F`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(appendObject(nil, recordObject(item, &truncated)))
		assert.Equal(
			t,
			`{"argv":["","rm","-rf","/"],"cmdline":"'' rm -rf /"}`,
			result,
			"should keep the empty argv[0] so the command line isn't misleading",
		)
	})

	t.Run("quoted proctitle", func(t *testing.T) {
		item, err := parseRecord(
			`type=PROCTITLE msg=audit(1.2:3): proctitle="/usr/sbin/cron"`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(appendObject(nil, recordObject(item, &truncated)))
		assert.Equal(
			t,
			`{"argv":["/usr/sbin/cron"],"cmdline":"/usr/sbin/cron"}`,
			result,
			"should be a single argument",
		)
	})

	t.Run("string too long", func(t *testing.T) {
		long := strings.Repeat("41", maxStringSize+10)
		item, err := parseRecord(`type=PATH msg=audit(1.2:3): name=` + long)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := recordObject(item, &truncated)
		value, _ := result.get("name")
		assert.Len(t, value, maxStringSize, "should cap the decoded name")
		assert.True(t, truncated, "should be truncated")
	})
}

func TestExecveObject(t *testing.T) {
	t.Run("hex arguments", func(t *testing.T) {
		// a2 is: echo "a b" | cat
		item, err := parseRecord(
			`type=EXECVE msg=audit(1.2:3): argc=3 a0="/bin/sh" a1="-c" a2=6563686F202261206222207C20636174`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(
			appendObject(nil, execveObject([]*record{item}, &truncated)),
		)
		assert.Equal(
			t,
			`{"argc":"3","argv":["/bin/sh","-c","echo \"a b\" | cat"],"cmdline":"/bin/sh -c 'echo \"a b\" | cat'"}`,
			result,
			"should decode and quote the arguments",
		)
	})

	t.Run("split argument", func(t *testing.T) {
		item, err := parseRecord(
			`type=EXECVE msg=audit(1.2:3): argc=2 a0="echo" a1_len=6 a1[0]=616263 a1[1]="def"`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(
			appendObject(nil, execveObject([]*record{item}, &truncated)),
		)
		assert.Equal(
			t,
			`{"argc":"2","argv":["echo","abcdef"],"cmdline":"echo abcdef"}`,
			result,
			"should join the chunks",
		)
	})

	t.Run("split argument with the wrong length", func(t *testing.T) {
		item, err := parseRecord(
			`type=EXECVE msg=audit(1.2:3): argc=2 a0="echo" a1_len=9 a1[0]=616263`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(
			appendObject(nil, execveObject([]*record{item}, &truncated)),
		)
		assert.Equal(
			t,
			`{"argc":"2","argv":["echo","abc"],"cmdline":"echo abc","argv_incomplete":true}`,
			result,
			"should flag the missing chunk",
		)
	})

	t.Run("arguments over two records", func(t *testing.T) {
		first, err := parseRecord(
			`type=EXECVE msg=audit(1.2:3): argc=4 a0="ls" a1="-l"`,
		)
		require.NoError(t, err, "must parse first record")
		second, err := parseRecord(
			`type=EXECVE msg=audit(1.2:3): a2="-a" a3="/tmp"`,
		)
		require.NoError(t, err, "must parse second record")
		truncated := false
		result := string(
			appendObject(
				nil,
				execveObject([]*record{first, second}, &truncated),
			),
		)
		assert.Equal(
			t,
			`{"argc":"4","argv":["ls","-l","-a","/tmp"],"cmdline":"ls -l -a /tmp"}`,
			result,
			"should merge both records",
		)
	})

	t.Run("argc lower than arguments", func(t *testing.T) {
		item, err := parseRecord(
			`type=EXECVE msg=audit(1.2:3): argc=1 a0="ls" a1="-l"`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(
			appendObject(nil, execveObject([]*record{item}, &truncated)),
		)
		assert.Equal(
			t,
			`{"argc":"1","argv":["ls"],"cmdline":"ls","argv_incomplete":true}`,
			result,
			"should flag the extra argument",
		)
	})

	t.Run("missing argument", func(t *testing.T) {
		item, err := parseRecord(
			`type=EXECVE msg=audit(1.2:3): argc=3 a0="ls" a2="-l"`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(
			appendObject(nil, execveObject([]*record{item}, &truncated)),
		)
		assert.Equal(
			t,
			`{"argc":"3","argv":["ls"],"cmdline":"ls","argv_incomplete":true}`,
			result,
			"should stop at the missing argument",
		)
	})

	t.Run("newline quote and escape", func(t *testing.T) {
		// a1 is: it's<newline>ok<ESC>[0m
		item, err := parseRecord(
			`type=EXECVE msg=audit(1.2:3): argc=2 a0="printf" a1=697427730A6F6B1B5B306D`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(
			appendObject(nil, execveObject([]*record{item}, &truncated)),
		)
		assert.Equal(
			t,
			`{"argc":"2","argv":["printf","it's\nok\u001b[0m"],"cmdline":"printf $'it\\'s\\nok\\x1b[0m'"}`,
			result,
			"should use ansi c quoting for control characters",
		)
	})

	t.Run("invalid utf8 argument", func(t *testing.T) {
		item, err := parseRecord(
			`type=EXECVE msg=audit(1.2:3): argc=2 a0="cat" a1=FF41`,
		)
		require.NoError(t, err, "must parse record")
		truncated := false
		result := string(
			appendObject(nil, execveObject([]*record{item}, &truncated)),
		)
		assert.Equal(
			t,
			`{"argc":"2","argv":["cat","\\xffA"],"cmdline":"cat $'\\xffA'","argv_hex":["636174","FF41"]}`,
			result,
			"should keep the hex of every argument",
		)
	})
}
