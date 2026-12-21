package server

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chromedp/chromedp"
)

// Proof screenshots: when a page opens a JavaScript dialog (the usual XSS
// proof), the browser is captured right after the dialog closes, so the
// result is on record even if the agent forgets to take one. The agent sees
// the screenshot's URL as an event; the finding's PoC tab lists them.

var (
	browserDataDir atomic.Value // string: the data directory, set when a browser starts
	proofMu        sync.Mutex
)

const proofGap = 10 * time.Second // one proof per tab per gap, so alert loops don't flood

type browserProof struct {
	TaskID int64     `json:"task_id"`
	At     time.Time `json:"at"`
	Tab    string    `json:"tab"`
	Dialog string    `json:"dialog"`
	Page   string    `json:"page"`
	Shot   string    `json:"shot"`
	Clip   string    `json:"clip,omitempty"` // GIF of the seconds around the dialog
}

func proofIndexPath() string {
	dir, _ := browserDataDir.Load().(string)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, "evidence", "browser-proofs.jsonl")
}

func (t *browserTab) proofShot(dialog, pageURL string) {
	t.mu.Lock()
	if time.Since(t.lastProof) < proofGap {
		t.mu.Unlock()
		return
	}
	t.lastProof = time.Now()
	t.mu.Unlock()
	idx := proofIndexPath()
	if idx == "" {
		return
	}
	fired := time.Now()
	time.Sleep(400 * time.Millisecond) // let the page paint what the payload did
	var png []byte
	err := t.run(context.Background(), 15*time.Second, func(ctx context.Context, tg *chromedp.Target) error {
		var err error
		png, err = chromedp.CaptureScreenshot()(ctx, tg)
		return err
	})
	if err != nil || len(png) == 0 {
		return
	}
	sum := sha256.Sum256(png)
	name := hex.EncodeToString(sum[:]) + ".png"
	screens := filepath.Join(filepath.Dir(idx), "screens")
	if os.MkdirAll(screens, 0o755) != nil || os.WriteFile(filepath.Join(screens, name), png, 0o644) != nil {
		return
	}
	shot := "/api/evidence/screens/" + name
	t.addEvent("proof", "screenshot taken after "+dialog+": "+shot+" (cite it in the finding)")
	p := browserProof{TaskID: t.proc.taskID, At: time.Now(), Tab: t.name, Dialog: dialog, Page: clip(pageURL, 2000), Shot: shot,
		Clip: t.proofClip(filepath.Dir(idx), fired)}
	if line, err := json.Marshal(p); err == nil {
		proofMu.Lock()
		if f, err := os.OpenFile(idx, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}
		proofMu.Unlock()
	}
	if p.Clip != "" {
		t.addEvent("proof", "clip of the moments around "+dialog+": "+p.Clip)
	}
}

// browserProofs lists a task's proof screenshots, newest first.
func browserProofs(taskID int64, limit int) []browserProof {
	idx := proofIndexPath()
	if idx == "" {
		return nil
	}
	f, err := os.Open(idx)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []browserProof
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var p browserProof
		if json.Unmarshal(sc.Bytes(), &p) == nil && (taskID == 0 || p.TaskID == taskID) {
			out = append(out, p)
		}
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func (s *Server) browserProofsAPI(w http.ResponseWriter, r *http.Request) {
	if s.m != nil {
		browserDataDir.CompareAndSwap(nil, s.m.dir)
	}
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	writeJSON(w, 200, map[string]any{"proofs": browserProofs(taskID, 50)})
}
