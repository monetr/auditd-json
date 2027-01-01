package main

import (
	"bytes"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ListenNotify points NOTIFY_SOCKET at a datagram socket at path (a file, or
// "@name" for an abstract socket) and returns the messages sent to it.
func ListenNotify(t *testing.T, path string) <-chan string {
	t.Helper()
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{
		Name: path,
		Net:  "unixgram",
	})
	require.NoError(t, err, "must listen on the notify socket")
	t.Cleanup(func() { listener.Close() })
	t.Setenv("NOTIFY_SOCKET", path)

	messages := make(chan string, 1000)
	go func() {
		buffer := make([]byte, 256)
		for {
			n, err := listener.Read(buffer)
			if err != nil {
				return
			}

			messages <- string(buffer[:n])
		}
	}()

	return messages
}

// ReadLines reads from input until it gets to the end and returns every line
// it got. Each read is a second after the last check so rotation checks
// happen every time.
func ReadLines(t *testing.T, input *tail) ([]string, []filePosition) {
	now := input.lastCheck
	var lines []string
	var positions []filePosition
	handle := func(line string, start filePosition, tooLong bool) error {
		lines = append(lines, line)
		positions = append(positions, start)
		return nil
	}
	for range 100 {
		now = now.Add(time.Second)
		atEnd, err := input.read(now, handle)
		require.NoError(t, err, "must read from the audit log")
		if atEnd {
			return lines, positions
		}
	}

	require.FailNow(t, "tail never got to the end")
	return nil, nil
}

// BashArgv has bash print each argument of cmdline followed by a NUL.
func BashArgv(cmdline string) ([]string, error) {
	output, err := exec.Command("bash", "-c", `printf '%s\0' `+cmdline).Output()
	if err != nil {
		return nil, err
	}

	parts := bytes.Split(bytes.TrimSuffix(output, []byte{0}), []byte{0})
	result := make([]string, len(parts))
	for i, part := range parts {
		result[i] = string(part)
	}

	return result, nil
}

// BashCommandArgv runs cmdline with bash as a command. PATH points nowhere so
// the command is never found, then bash hands it and its arguments to
// command_not_found_handle which prints each one followed by a NUL. An empty
// PATH would have bash look in the current directory.
func BashCommandArgv(cmdline string) ([]string, error) {
	command := exec.Command(
		"bash",
		"-c",
		`command_not_found_handle() { printf '%s\0' "$@"; }; `+cmdline,
	)
	command.Env = []string{
		"PATH=/nonexistent",
	}
	output, err := command.Output()
	if err != nil {
		return nil, err
	}

	parts := bytes.Split(bytes.TrimSuffix(output, []byte{0}), []byte{0})
	result := make([]string, len(parts))
	for i, part := range parts {
		result[i] = string(part)
	}

	return result, nil
}
