package main

import (
	"fmt"
	"os"
	"sync"
	"time"
)

var (
	logMutex sync.Mutex
)

func Log(msg string) {
	logMutex.Lock()
	defer logMutex.Unlock()
	ts := time.Now().Format("2006-01-02 15:04:05")
	fmt.Fprintf(os.Stdout, "[%s] %s\n", ts, msg)
}

func Logf(format string, args ...interface{}) {
	Log(fmt.Sprintf(format, args...))
}

func LogError(msg string, err error) {
	Log(fmt.Sprintf("%s: %v", msg, err))
}