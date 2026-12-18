package main

import (
	"context"
	"database/sql"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"log"
	"math/rand"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type App struct {
	ctx        context.Context
	scanMu     sync.Mutex
	activeScan *portScan
	nextScanID uint64
	historyDB  *sql.DB
	cipher     *fieldCipher

	schedulerMu   sync.Mutex
	schedulerStop chan struct{}

	rateMu     sync.Mutex
	scanPaused bool
	pauseCond  *sync.Cond
	activeBulk bool
}

type ScanRateControl struct {
	RPS      int `json:"rps"`      // 0 = unlimited
	JitterMs int `json:"jitterMs"` // 0..N random extra delay
}

func (c ScanRateControl) normalized() ScanRateControl {
	if c.RPS < 0 {
		c.RPS = 0
	}
	if c.RPS > 50 {
		c.RPS = 50
	}
	if c.JitterMs < 0 {
		c.JitterMs = 0
	}
	if c.JitterMs > 5000 {
		c.JitterMs = 5000
	}
	return c
}

func NewApp() *App {
	a := &App{}
	a.pauseCond = sync.NewCond(&a.rateMu)
	return a
}

type portScan struct {
	id     uint64
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	status scanStatus
}

type scanStatus string

const (
	scanStatusRunning   scanStatus = "running"
	scanStatusCompleted scanStatus = "completed"
	scanStatusCancelled scanStatus = "cancelled"
	scanStatusFailed    scanStatus = "failed"

	defaultScanWorkers = 150
	maxScanWorkers     = 512
	defaultScanTimeout = 800
	maxScanTimeout     = 30_000
	scanResolveTimeout = 5 * time.Second
)

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	log.Println("Codexa Scanner: Starting up...")
	configDir, err := os.UserConfigDir()
	if err != nil {
		log.Printf("Codexa Scanner: local scan history unavailable: %v", err)
		return
	}
	log.Printf("Codexa Scanner: Config dir: %s", configDir)
	dir := filepath.Join(configDir, "CodexaScanner")
	if err := os.MkdirAll(dir, 0700); err != nil {
		log.Printf("Codexa Scanner: local scan history unavailable: %v", err)
		return
	}
	log.Printf("Codexa Scanner: Data dir: %s", dir)
	dbPath := filepath.Join(dir, "history.sqlite")
	log.Printf("Codexa Scanner: Database path: %s", dbPath)
	db, cipher, err := openEncryptedHistory(dbPath)
	if err != nil {
		log.Printf("Codexa Scanner: local scan history unavailable at %s: %v", dbPath, err)
		return
	}
	log.Println("Codexa Scanner: Database opened successfully")
	a.historyDB = db
	a.cipher = cipher
	log.Printf("Codexa Scanner: history encryption on (key source: %s)", cipher.source)
	loadCachedFeedAdvisories(db)
	a.startScheduler()
	log.Println("Codexa Scanner: Startup complete")
}

// GetHistoryDBPath returns the path to the SQLite database file for debugging.
func (a *App) GetHistoryDBPath() string {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(configDir, "CodexaScanner", "history.sqlite")
}

// IsHistoryDBReady returns whether the history database is initialized.
func (a *App) IsHistoryDBReady() bool {
	return a != nil && a.historyDB != nil
}

func (a *App) shutdown(context.Context) {
	a.stopScheduler()
	if a.historyDB != nil {
		if err := a.historyDB.Close(); err != nil {
			log.Printf("Codexa Scanner: closing scan history: %v", err)
		}
	}
}

func (a *App) PauseScans() {
	if a == nil {
		return
	}
	a.rateMu.Lock()
	a.scanPaused = true
	a.rateMu.Unlock()
	a.emitScanControl("paused")
}

func (a *App) ResumeScans() {
	if a == nil {
		return
	}
	a.rateMu.Lock()
	a.scanPaused = false
	if a.pauseCond != nil {
		a.pauseCond.Broadcast()
	}
	a.rateMu.Unlock()
	a.emitScanControl("running")
}

func (a *App) emitScanControl(state string) {
	if a != nil && a.ctx != nil {
		runtime.EventsEmit(a.ctx, "scan:control", state)
	}
}

func (a *App) IsScansPaused() bool {
	if a == nil {
		return false
	}
	a.rateMu.Lock()
	defer a.rateMu.Unlock()
	return a.scanPaused
}

func (a *App) waitIfPaused(ctx context.Context) bool {
	if a == nil {
		return true
	}
	for {
		a.rateMu.Lock()
		paused := a.scanPaused
		a.rateMu.Unlock()
		if !paused {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (a *App) waitForRateSlot(ctx context.Context, last time.Time, rc ScanRateControl) (time.Time, bool) {
	rc = rc.normalized()
	if !a.waitIfPaused(ctx) {
		return last, false
	}
	delay := time.Duration(0)
	if rc.RPS > 0 {
		interval := time.Second / time.Duration(rc.RPS)
		if !last.IsZero() {
			next := last.Add(interval)
			if now := time.Now(); next.After(now) {
				delay = next.Sub(now)
			}
		}
	}
	if rc.JitterMs > 0 {
		delay += time.Duration(rand.Intn(rc.JitterMs+1)) * time.Millisecond
	}
	if delay > 0 {
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return last, false
		case <-t.C:
		}
	}
	if !a.waitIfPaused(ctx) {
		return time.Now(), false
	}
	return time.Now(), true
}
