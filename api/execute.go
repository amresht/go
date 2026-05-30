package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

type ExecutionResult struct {
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	Error  string `json:"error,omitempty"`
}

func (h *Handler) handleExecute(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	
	idStr := strings.TrimPrefix(r.URL.Path, "/execute/")
	var s Script
	err := h.db.QueryRow("SELECT id, name, content FROM scripts WHERE id = ?", idStr).Scan(&s.ID, &s.Name, &s.Content)
	if err == sql.ErrNoRows {
		http.Error(w, "Not found", http.StatusNotFound)
		return
	} else if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	
	tmpDir := os.TempDir()
	if os.Getenv("AWS_LAMBDA_FUNCTION_NAME") != "" {
		tmpDir = "/tmp"
	}
	
	scriptPath := filepath.Join(tmpDir, fmt.Sprintf("script_%d.sh", s.ID))
	err = os.WriteFile(scriptPath, []byte(s.Content), 0700)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer os.Remove(scriptPath)
	
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	
	cmd := exec.CommandContext(ctx, "sh", scriptPath)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/local/bin"} // restrict env vars
	
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	
	err = cmd.Run()
	
	res := ExecutionResult{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
	if err != nil {
		res.Error = err.Error()
		if ctx.Err() == context.DeadlineExceeded {
			res.Error = "Execution timed out"
		}
	}
	
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(res)
}
