package main

import (
	"encoding/json"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
)

func TestParseRecord(t *testing.T) {
	t.Run("syscall with enriched fields", func(t *testing.T) {
		line := `type=SYSCALL msg=audit(1798782842.434:140722): arch=c000003e syscall=59 success=yes exit=0 a0=989863b0150 items=3 tty=(none) comm="iptables" exe="/usr/sbin/xtables-nft-multi" key="rule_exec"` + "\x1d" + `ARCH=x86_64 SYSCALL=execve AUID="unset" UID="root"`
		result, err := parseRecord(line)
		assert.NoError(t, err, "must parse record")
		assert.Equal(t, "SYSCALL", result.kind, "should have the type")
		assert.Equal(
			t,
			"1798782842.434:140722",
			result.id,
			"should have the whole stamp as the id",
		)
		assert.EqualValues(
			t,
			1798782842,
			result.seconds,
			"should have the seconds",
		)
		assert.EqualValues(
			t,
			434,
			result.millis,
			"should have the milliseconds",
		)
		assert.Equal(t, "140722", result.serial, "should have the serial")
		assert.Equal(t, []field{
			{
				key:   "arch",
				value: "c000003e",
			},
			{
				key:   "syscall",
				value: "59",
			},
			{
				key:   "success",
				value: "yes",
			},
			{
				key:   "exit",
				value: "0",
			},
			{
				key:   "a0",
				value: "989863b0150",
			},
			{
				key:   "items",
				value: "3",
			},
			{
				key:   "tty",
				value: "(none)",
			},
			{
				key:    "comm",
				value:  "iptables",
				quoted: true,
			},
			{
				key:    "exe",
				value:  "/usr/sbin/xtables-nft-multi",
				quoted: true,
			},
			{
				key:    "key",
				value:  "rule_exec",
				quoted: true,
			},
		}, result.fields, "should have the raw fields")
		assert.Equal(t, []field{
			{
				key:   "ARCH",
				value: "x86_64",
			},
			{
				key:   "SYSCALL",
				value: "execve",
			},
			{
				key:    "AUID",
				value:  "unset",
				quoted: true,
			},
			{
				key:    "UID",
				value:  "root",
				quoted: true,
			},
		}, result.enriched, "should have the enriched fields")
	})

	t.Run("enriched right after a bare value", func(t *testing.T) {
		line := `type=PATH msg=audit(1798782842.434:140722): item=2 name="/lib64/ld-linux-x86-64.so.2" cap_frootid=0` + "\x1d" + `OUID="root" OGID="root"`
		result, err := parseRecord(line)
		assert.NoError(t, err, "must parse record")
		assert.Equal(
			t,
			"0",
			result.fields[2].value,
			"should stop the bare value at the separator",
		)
		assert.Equal(
			t,
			"OUID",
			result.enriched[0].key,
			"should start the enriched part right after the separator",
		)
	})

	t.Run("sockaddr braces", func(t *testing.T) {
		line := `type=SOCKADDR msg=audit(1798780395.878:132899): saddr=100000000000000000000000` + "\x1d" + `SADDR={ saddr_fam=netlink nlnk-fam=16 nlnk-pid=0 }`
		result, err := parseRecord(line)
		assert.NoError(t, err, "must parse record")
		assert.Equal(t, []field{
			{
				key:    "SADDR",
				quoted: true,
				nested: []field{
					{
						key:   "saddr_fam",
						value: "netlink",
					},
					{
						key:   "nlnk-fam",
						value: "16",
					},
					{
						key:   "nlnk-pid",
						value: "0",
					},
				},
			},
		}, result.enriched, "should nest the brace fields")
	})

	t.Run("user command msg", func(t *testing.T) {
		line := `type=USER_CMD msg=audit(1798782053.770:139343): pid=1067766 uid=1000 auid=1000 ses=464 subj=unconfined msg='cwd="/home/deploy" cmd=2F62696E2F7368 exe="/usr/bin/sudo" terminal=? res=success'` + "\x1d" + `UID="deploy" AUID="deploy"`
		result, err := parseRecord(line)
		assert.NoError(t, err, "must parse record")
		keys := make([]string, 0, len(result.fields))
		for _, item := range result.fields {
			keys = append(keys, item.key)
		}

		assert.Equal(t, []string{
			"pid",
			"uid",
			"auid",
			"ses",
			"subj",
			"cwd",
			"cmd",
			"exe",
			"terminal",
			"res",
		}, keys, "should merge the msg fields into the record")
		assert.Len(t, result.enriched, 2, "should have the enriched fields")
	})

	t.Run("msg key collides", func(t *testing.T) {
		line := `type=USER_AVC msg=audit(1.2:3): pid=1 uid=0 msg='pid=5 op=thing'`
		result, err := parseRecord(line)
		assert.NoError(t, err, "must parse record")
		assert.Equal(
			t,
			"msg_pid",
			result.fields[2].key,
			"should prefix the inner pid",
		)
		assert.Equal(
			t,
			"5",
			result.fields[2].value,
			"should keep the inner value",
		)
	})

	t.Run("msg that is not key value", func(t *testing.T) {
		line := `type=USER_AVC msg=audit(1.2:3): pid=1 msg='avc:  received policyload notice (seqno=2)  exe="/usr/lib/systemd/systemd"'`
		result, err := parseRecord(line)
		assert.NoError(t, err, "must parse record")
		assert.Equal(t, "msg", result.fields[1].key, "should keep msg")
		assert.Equal(
			t,
			`avc:  received policyload notice (seqno=2)  exe="/usr/lib/systemd/systemd"`,
			result.fields[1].value,
			"should keep the text as it was",
		)
	})

	t.Run("node prefix", func(t *testing.T) {
		result, err := parseRecord(
			`node=node-a type=BPF msg=audit(1798780807.366:137096): prog-id=1446 op=UNLOAD`,
		)
		assert.NoError(t, err, "must parse record")
		assert.Equal(t, "node-a", result.node, "should have the node")
		assert.Equal(
			t,
			"BPF",
			result.kind,
			"should have the type after the node",
		)
	})

	t.Run("null key and empty value", func(t *testing.T) {
		result, err := parseRecord(
			`type=SYSCALL msg=audit(1.2:3): key=(null) empty= last=1`,
		)
		assert.NoError(t, err, "must parse record")
		assert.Equal(t, []field{
			{
				key:   "key",
				value: "(null)",
			},
			{
				key:   "empty",
				value: "",
			},
			{
				key:   "last",
				value: "1",
			},
		}, result.fields, "should keep the null key and the empty value")
	})

	t.Run("only a header", func(t *testing.T) {
		result, err := parseRecord(
			`type=EOE msg=audit(1798780807.366:137096): `,
		)
		assert.NoError(t, err, "must parse record")
		assert.Equal(t, "EOE", result.kind, "should have the type")
		assert.Empty(t, result.fields, "should have no fields")
	})

	t.Run("words that are not fields", func(t *testing.T) {
		result, err := parseRecord(
			`type=AVC msg=audit(1.2:3): avc:  denied  { read } for  pid=10`,
		)
		assert.NoError(t, err, "must parse record")
		assert.Equal(t, []field{
			{
				key:   "pid",
				value: "10",
			},
			{
				key:    "text",
				value:  "avc: denied { read } for",
				quoted: true,
			},
		}, result.fields, "should keep the words as text")
	})

	t.Run("not an audit record", func(t *testing.T) {
		_, err := parseRecord(`hello world`)
		assert.EqualError(
			t,
			err,
			"record does not start with a type",
			"should not parse",
		)
	})

	t.Run("bad id", func(t *testing.T) {
		_, err := parseRecord(`type=BPF msg=audit(abc): prog-id=1`)
		assert.EqualError(
			t,
			err,
			"failed to parse audit id [abc]",
			"should not parse",
		)
	})

	t.Run("unterminated quote", func(t *testing.T) {
		_, err := parseRecord(`type=PATH msg=audit(1.2:3): name="/etc/passwd`)
		assert.EqualError(
			t,
			err,
			"value for [name] is missing its closing quote",
			"should not parse",
		)
	})
}

func FuzzParseRecord(f *testing.F) {
	f.Add(
		`type=SYSCALL msg=audit(1798782842.434:140722): arch=c000003e syscall=59 success=yes comm="iptables" key="rule_exec"` + "\x1d" + `ARCH=x86_64 SYSCALL=execve`,
	)
	f.Add(
		`type=SOCKADDR msg=audit(1798780395.878:132899): saddr=100000000000000000000000` + "\x1d" + `SADDR={ saddr_fam=netlink nlnk-fam=16 nlnk-pid=0 }`,
	)
	f.Add(
		`type=USER_CMD msg=audit(1798782053.770:139343): pid=1 uid=1000 msg='cwd="/home/deploy" cmd=2F62696E2F7368 exe="/usr/bin/sudo" terminal=? res=success'` + "\x1d" + `UID="deploy"`,
	)
	f.Add(
		`type=EXECVE msg=audit(1.2:3): argc=2 a0="ls" a1_len=4 a1[0]=41 a1[1]=424344`,
	)
	f.Add(`type=PROCTITLE msg=audit(1.2:3): proctitle=69707461626C6573002D77`)
	f.Add(`node=a type=EOE msg=audit(1.2:3): `)
	f.Add(`type=USER_CMD msg=audit(1.2:3): pid=1 msg='key={ a=b }'`)
	f.Fuzz(func(t *testing.T, line string) {
		item, err := parseRecord(line)
		if err != nil {
			return
		}

		result := appendObject(
			nil,
			buildEvent([]*record{item}, 0, false, &stats{}),
		)
		// json.Valid does not check the strings are valid UTF-8.
		if !json.Valid(result) || !utf8.Valid(result) {
			t.Fatalf("event for %q is not valid json", line)
		}
	})
}

func BenchmarkParseRecord(bench *testing.B) {
	line := `type=SYSCALL msg=audit(1798782842.434:140722): arch=c000003e syscall=59 success=yes exit=0 a0=989863b0150 a1=9898832fc80 a2=9898b2b4d20 a3=0 items=3 ppid=1741 pid=1103363 auid=4294967295 uid=0 gid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=4294967295 comm="iptables" exe="/usr/sbin/xtables-nft-multi" subj=unconfined key="rule_exec"` + "\x1d" + `ARCH=x86_64 SYSCALL=execve AUID="unset" UID="root" GID="root" EUID="root" SUID="root" FSUID="root" EGID="root" SGID="root" FSGID="root"`
	bench.SetBytes(int64(len(line)))
	for bench.Loop() {
		item, err := parseRecord(line)
		if err != nil {
			bench.Fatal(err)
		}

		appendObject(nil, buildEvent([]*record{item}, 0, false, &stats{}))
	}
}
