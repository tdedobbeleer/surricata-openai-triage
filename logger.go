package main

import (
	"fmt"
	"os"
	"sync"
	"time"
)

var (
	logMutex   sync.Mutex
	logLocation *time.Location
)

func init() {
	// Support TZ env var for custom timezone (e.g., "Europe/Berlin", "America/New_York")
	if tz := os.Getenv("TZ"); tz != "" {
		loc, err := time.LoadLocation(tz)
		if err == nil {
			logLocation = loc
		}
	}
	if logLocation == nil {
		logLocation = time.Local
	}
}

func Log(msg string) {
	logMutex.Lock()
	defer logMutex.Unlock()
	ts := time.Now().In(logLocation).Format("2006-01-02 15:04:05")
	fmt.Fprintf(os.Stdout, "[%s] %s\n", ts, msg)
}

func Logf(format string, args ...interface{}) {
	Log(fmt.Sprintf(format, args...))
}

func LogError(msg string, err error) {
	Log(fmt.Sprintf("%s: %v", msg, err))
}