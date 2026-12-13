package main

import (
	"bufio"
	"encoding/json"
	"os"
	"sync"
	"time"
)

type SuricataTailer struct {
	EVEPath      string
	file         *os.File
	reader       *bufio.Reader
	curSize      int64
	curModTime   time.Time
	stats        Stats
	statsMu      sync.Mutex
	lastStatsLog time.Time
}

func NewSuricataTailer(evePath string) *SuricataTailer {
	return &SuricataTailer{
		EVEPath:      evePath,
		lastStatsLog: time.Now(),
	}
}

func (s *SuricataTailer) Start() error {
	for {
		if _, err := os.Stat(s.EVEPath); err == nil {
			break
		}
		Logf("Waiting for %s to appear...", s.EVEPath)
		time.Sleep(2 * time.Second)
	}

	file, err := os.Open(s.EVEPath)
	if err != nil {
		return err
	}

	s.file = file
	s.reader = bufio.NewReader(file)

	info, err := file.Stat()
	if err != nil {
		return err
	}
	s.curSize = info.Size()
	s.curModTime = info.ModTime()

	file.Seek(0, 2)
	Logf("Tailing %s from offset %d", s.EVEPath, file.Size())

	return nil
}

func (s *SuricataTailer) ReadEvent() (*AlertEvent, error) {
	for {
		line, err := s.reader.ReadBytes('\n')
		if err != nil {
			if err.Error() == "EOF" {
				s.checkRotation()
				time.Sleep(200 * time.Millisecond)
				continue
			}
			return nil, err
		}

		if len(line) == 0 {
			continue
		}

		var evt AlertEvent
		if err := json.Unmarshal(line, &evt); err != nil {
			continue
		}

		return &evt, nil
	}
}

func (s *SuricataTailer) checkRotation() {
	info, err := os.Stat(s.EVEPath)
	if err != nil {
		return
	}

	currentSize := info.Size()
	currentModTime := info.ModTime()

	if currentSize < s.curSize || currentModTime.Before(s.curModTime) {
		Logf("Detected rotation/truncation on %s; reopening...", s.EVEPath)
		s.file.Close()
		
		file, err := os.Open(s.EVEPath)
		if err != nil {
			Logf("Error reopening file: %v", err)
			return
		}
		s.file = file
		s.reader = bufio.NewReader(file)
		s.curSize = currentSize
		s.curModTime = currentModTime
	}
}

func (s *SuricataTailer) IncrementStat(field string) {
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	
	switch field {
	case "alerts_total":
		s.stats.AlertsTotal++
	case "skipped_noisy":
		s.stats.SkippedNoisy++
	case "skipped_cached":
		s.stats.SkippedCached++
	case "skipped_dedup":
		s.stats.SkippedDedup++
	case "triaged":
		s.stats.Triaged++
	}
}

func (s *SuricataTailer) LogStats() {
	s.statsMu.Lock()
	now := time.Now()
	if now.Sub(s.lastStatsLog) >= 300*time.Second {
		Logf("HEARTBEAT (last 5m): alerts=%d triaged=%d cached=%d noisy=%d dedup=%d",
			s.stats.AlertsTotal, s.stats.Triaged, s.stats.SkippedCached, s.stats.SkippedNoisy, s.stats.SkippedDedup)
		s.stats = Stats{}
		s.lastStatsLog = now
	}
	s.statsMu.Unlock()
}

func (s *SuricataTailer) Close() {
	if s.file != nil {
		s.file.Close()
	}
}