package stats

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type sessionRecord struct {
	Time     string `json:"time"`
	Type     string `json:"type"`
	Version  int    `json:"version"`
	Rows     []Row  `json:"rows,omitempty"`
	Profiles *int64 `json:"profiles,omitempty"`
}

// Session пишет обезличенные снимки в отдельный файл запуска.
type Session struct {
	file  *os.File
	buf   *bufio.Writer
	json  *json.Encoder
	mutex chan struct{}
}

// Start создаёт новый файл сессии и записывает его начало.
func Start(dir string, now time.Time) (*Session, string, error) {
	if dir == "" {
		dir = "stats"
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", fmt.Errorf("create stats directory: %w", err)
	}
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, "", fmt.Errorf("make stats session id: %w", err)
	}
	name := fmt.Sprintf("session-%s-%s.jsonl", now.UTC().Format("20060102T150405.000000000Z"), hex.EncodeToString(suffix[:]))
	path := filepath.Join(dir, name)
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, "", fmt.Errorf("create stats session: %w", err)
	}
	buf := bufio.NewWriter(file)
	s := &Session{file: file, buf: buf, json: json.NewEncoder(buf), mutex: make(chan struct{}, 1)}
	if err := s.lockWrite(sessionRecord{Time: now.UTC().Format(time.RFC3339Nano), Type: "start", Version: 1}, false); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return nil, "", err
	}
	return s, path, nil
}

func (s *Session) lockWrite(record sessionRecord, syncFile bool) error {
	s.mutex <- struct{}{}
	defer func() { <-s.mutex }()
	if err := s.json.Encode(record); err != nil {
		return err
	}
	if err := s.buf.Flush(); err != nil {
		return err
	}
	if syncFile {
		return s.file.Sync()
	}
	return nil
}

// Snapshot дописывает агрегаты текущего интервала.
func (s *Session) Snapshot(now time.Time, rows []Row) error {
	if s == nil {
		return nil
	}
	return s.lockWrite(sessionRecord{Time: now.UTC().Format(time.RFC3339Nano), Type: "snapshot", Version: 1, Rows: rows}, true)
}

// Close записывает последний snapshot, число профилей и закрывает файл.
func (s *Session) Close(now time.Time, rows []Row, profiles int64) error {
	if s == nil {
		return nil
	}
	s.mutex <- struct{}{}
	defer func() { <-s.mutex }()
	if err := s.json.Encode(sessionRecord{Time: now.UTC().Format(time.RFC3339Nano), Type: "end", Version: 1, Rows: rows, Profiles: &profiles}); err != nil {
		_ = s.file.Close()
		return err
	}
	if err := s.buf.Flush(); err != nil {
		_ = s.file.Close()
		return err
	}
	if err := s.file.Sync(); err != nil {
		_ = s.file.Close()
		return err
	}
	return s.file.Close()
}
