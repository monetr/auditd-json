package main

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestShellJoin(t *testing.T) {
	t.Run("bare", func(t *testing.T) {
		result := shellJoin([]string{
			"iptables",
			"-w",
			"5",
			"--table=nat",
			"/usr/sbin/x_y@z%a+b,c:d",
		})
		assert.Equal(
			t,
			"iptables -w 5 --table=nat /usr/sbin/x_y@z%a+b,c:d",
			result,
			"should leave plain words bare",
		)
	})

	t.Run("single quoted", func(t *testing.T) {
		result := shellJoin([]string{
			"sh",
			"-c",
			"echo $HOME 2>&1 | cat",
		})
		assert.Equal(
			t,
			"sh -c 'echo $HOME 2>&1 | cat'",
			result,
			"should single quote special characters",
		)
	})

	t.Run("embedded single quote", func(t *testing.T) {
		result := shellJoin([]string{
			"echo",
			"it's",
		})
		assert.Equal(
			t,
			`echo 'it'"'"'s'`,
			result,
			"should close and reopen the quotes",
		)
	})

	t.Run("control characters", func(t *testing.T) {
		result := shellJoin([]string{
			"printf",
			"a\tb\nc\x1b'\\",
		})
		assert.Equal(
			t,
			`printf $'a\tb\nc\x1b\'\\'`,
			result,
			"should use ansi c quoting",
		)
	})

	t.Run("invalid utf8", func(t *testing.T) {
		result := shellJoin([]string{
			"cat",
			"\xff\xfe",
		})
		assert.Equal(
			t,
			`cat $'\xff\xfe'`,
			result,
			"should hex escape bad bytes",
		)
	})

	t.Run("unicode", func(t *testing.T) {
		result := shellJoin([]string{
			"echo",
			"héllo",
		})
		assert.Equal(
			t,
			`echo 'héllo'`,
			result,
			"should keep valid unicode as is",
		)
	})

	t.Run("empty", func(t *testing.T) {
		result := shellJoin([]string{
			"echo",
			"",
		})
		assert.Equal(t, `echo ''`, result, "should quote the empty string")
	})

	t.Run("first word", func(t *testing.T) {
		assert.Equal(t, `'FOO=bar' x`, shellJoin([]string{
			"FOO=bar",
			"x",
		}), "should quote a variable assignment")
		assert.Equal(t, `'time' x`, shellJoin([]string{
			"time",
			"x",
		}), "should quote a reserved word")
		assert.Equal(t, `x FOO=bar time`, shellJoin([]string{
			"x",
			"FOO=bar",
			"time",
		}), "should leave them bare after the command")
	})

	t.Run("first word round trip through bash", func(t *testing.T) {
		if _, err := exec.LookPath("bash"); err != nil {
			t.Skip("bash is not installed")
		}

		for _, value := range []string{
			"FOO=bar",
			"if",
		} {
			argv := []string{
				value,
				"x",
			}
			result, err := BashCommandArgv(shellJoin(argv))
			assert.NoError(t, err, "should run bash for %q", value)
			assert.Equal(
				t,
				argv,
				result,
				"should get the same command and arguments back from bash",
			)
		}
	})

	t.Run("round trip through bash", func(t *testing.T) {
		if _, err := exec.LookPath("bash"); err != nil {
			t.Skip("bash is not installed")
		}

		argv := []string{
			"/bin/sh",
			"-c",
			`echo "a b" | cat`,
			"it's",
			"",
			"a\tb\nc\x1b[0m",
			"\xff\xfeok",
			"\u0085next line",
			"$(rm -rf /)",
			"héllo",
			`back\slash`,
		}
		result, err := BashArgv(shellJoin(argv))
		require.NoError(t, err, "must run bash")
		assert.Equal(
			t,
			argv,
			result,
			"should get the same arguments back from bash",
		)
	})
}

func FuzzShellJoin(f *testing.F) {
	if _, err := exec.LookPath("bash"); err != nil {
		f.Skip("bash is not installed")
	}

	f.Add("simple", `echo "a b" | cat`)
	f.Add("it's", "a\tb\nc\x1b[0m")
	f.Add("\xff\xfe", "")
	f.Add("\u0085", "$'\\x41'")
	f.Fuzz(func(t *testing.T, first string, second string) {
		// Arguments can't have NUL bytes in them.
		if strings.IndexByte(first, 0) >= 0 ||
			strings.IndexByte(second, 0) >= 0 {
			return
		}

		argv := []string{
			first,
			second,
		}
		result, err := BashArgv(shellJoin(argv))
		if err != nil {
			t.Fatal(err)
		}

		if len(result) != 2 || result[0] != first || result[1] != second {
			t.Fatalf("%q came back from bash as %q", argv, result)
		}
	})
}
