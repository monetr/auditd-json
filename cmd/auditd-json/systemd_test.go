package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSdNotify(t *testing.T) {
	t.Run("not under systemd", func(t *testing.T) {
		t.Setenv("NOTIFY_SOCKET", "")
		assert.NoError(t, sdNotify("READY=1"), "should do nothing")
	})

	for name, path := range map[string]string{
		"socket file":     filepath.Join(t.TempDir(), "notify"),
		"abstract socket": fmt.Sprintf("@auditd-json-test-%d", os.Getpid()),
	} {
		t.Run(name, func(t *testing.T) {
			messages := ListenNotify(t, path)
			require.NoError(t, sdNotify("READY=1"), "must notify")
			select {
			case message := <-messages:
				assert.Equal(t, "READY=1", message, "should send the state")
			case <-time.After(5 * time.Second):
				assert.Fail(t, "nothing was received")
			}
		})
	}

	t.Run("socket missing", func(t *testing.T) {
		t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "missing"))
		assert.Error(t, sdNotify("READY=1"), "should fail")
	})
}

func TestWatchdogInterval(t *testing.T) {
	self := strconv.Itoa(os.Getpid())
	for _, item := range []struct {
		name     string
		usec     string
		pid      string
		expected time.Duration
	}{
		{"off", "", "", 0},
		{"set", "2000000", "", 2 * time.Second},
		{"for this process", "2000000", self, 2 * time.Second},
		// systemd only sets WATCHDOG_PID for the main process, a child that
		// inherited the variables must not ping.
		{"for another process", "2000000", "1", 0},
		{"not a number", "two seconds", "", 0},
		{"zero", "0", "", 0},
		{"negative", "-5", "", 0},
	} {
		t.Run(item.name, func(t *testing.T) {
			t.Setenv("WATCHDOG_USEC", item.usec)
			t.Setenv("WATCHDOG_PID", item.pid)
			assert.Equal(t, item.expected, watchdogInterval(), "should read the watchdog interval")
		})
	}
}

func TestSystemdListener(t *testing.T) {
	self := strconv.Itoa(os.Getpid())
	for _, item := range []struct {
		name string
		pid  string
		fds  string
	}{
		{"not socket activated", "", ""},
		// Only the process systemd started may use the sockets, and file
		// descriptor 3 must not be touched in any other.
		{"for another process", "1", "1"},
		{"no sockets", self, "0"},
		{"not a number", self, "one"},
	} {
		t.Run(item.name, func(t *testing.T) {
			t.Setenv("LISTEN_PID", item.pid)
			t.Setenv("LISTEN_FDS", item.fds)
			listener, err := systemdListener()
			assert.NoError(t, err, "should not fail")
			assert.Nil(t, listener, "should not have a socket")
		})
	}

	// systemd passes the socket as file descriptor 3 and sets LISTEN_PID to the
	// pid of the process it started. That needs a child process: it runs this
	// same test with the socket in ExtraFiles, sets LISTEN_PID to itself and
	// answers one connection.
	t.Run("passed socket", func(t *testing.T) {
		if os.Getenv("AUDITD_JSON_LISTENER_CHILD") == "1" {
			t.Setenv("LISTEN_PID", self)
			listener, err := systemdListener()
			require.NoError(t, err, "must use the passed socket")
			require.NotNil(t, listener, "must have a socket")
			defer listener.Close()

			conn, err := listener.Accept()
			require.NoError(t, err, "must accept a connection")
			defer conn.Close()
			_, err = conn.Write([]byte("hello"))
			require.NoError(t, err, "must write to the connection")
			return
		}

		listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err, "must listen")
		defer listener.Close()
		file, err := listener.File()
		require.NoError(t, err, "must get the listening socket")
		defer file.Close()

		child := exec.Command(os.Args[0], "-test.run=^TestSystemdListener$/^passed_socket$")
		child.Env = append(os.Environ(), "AUDITD_JSON_LISTENER_CHILD=1", "LISTEN_FDS=1")
		child.ExtraFiles = []*os.File{file}
		var output []byte
		done := make(chan error, 1)
		go func() {
			var err error
			output, err = child.CombinedOutput()
			done <- err
		}()

		conn, err := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
		require.NoError(t, err, "must connect")
		defer conn.Close()
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(10*time.Second)), "must set a deadline")
		answer, err := io.ReadAll(conn)
		assert.NoError(t, err, "should read the answer")
		assert.Equal(t, "hello", string(answer), "should be answered by the child on the passed socket")

		select {
		case err := <-done:
			assert.NoError(t, err, "child should pass: %s", output)
		case <-time.After(10 * time.Second):
			assert.Fail(t, "child did not exit")
		}
	})
}
