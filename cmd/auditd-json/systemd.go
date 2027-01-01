package main

import (
	"net"
	"os"
	"strconv"
	"time"

	"github.com/pkg/errors"
)

// sdNotify sends state, for example "READY=1", to systemd using the sd_notify
// protocol. It does nothing when we aren't run by systemd with Type=notify.
func sdNotify(state string) error {
	path := os.Getenv("NOTIFY_SOCKET")
	if path == "" {
		return nil
	}

	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{
		Name: path,
		Net:  "unixgram",
	})
	if err != nil {
		return errors.Wrap(err, "failed to connect to systemd notify socket")
	}
	defer conn.Close()
	_, err = conn.Write([]byte(state))
	return errors.Wrap(err, "failed to notify systemd")
}

// systemdListener returns the socket systemd passed in with socket activation,
// or nil when there isn't one. systemd makes the socket outside of the
// service's network namespace, so it works with PrivateNetwork=yes and
// RestrictAddressFamilies=AF_UNIX.
func systemdListener() (net.Listener, error) {
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return nil, nil
	}

	count, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || count < 1 {
		return nil, nil
	}

	// Passed sockets start at file descriptor 3, only the first one is used.
	file := os.NewFile(3, "systemd socket")
	defer file.Close()

	listener, err := net.FileListener(file)
	if err != nil {
		return nil, errors.Wrap(err, "failed to use the socket systemd passed in")
	}

	return listener, nil
}

// watchdogInterval returns systemd's watchdog interval for this process, or 0
// if the watchdog is off.
func watchdogInterval() time.Duration {
	usec, err := strconv.ParseInt(os.Getenv("WATCHDOG_USEC"), 10, 64)
	if err != nil || usec <= 0 {
		return 0
	}

	if pid := os.Getenv(
		"WATCHDOG_PID",
	); pid != "" &&
		pid != strconv.Itoa(os.Getpid()) {
		return 0
	}

	return time.Duration(usec) * time.Microsecond
}
