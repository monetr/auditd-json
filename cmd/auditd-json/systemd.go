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
