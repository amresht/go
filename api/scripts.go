package api

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

type Script struct {
	ID                   int    `json:"id"`
	Name                 string `json:"name"`
	Content              string `json:"content"`
	Parameters           string `json:"parameters,omitempty"`
	ExecutionPermissions string `json:"execution_permissions,omitempty"`
}

func (h *Handler) handleScripts(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var s Script
		if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		
		res, err := h.db.Exec("INSERT INTO scripts (name, content, parameters, execution_permissions) VALUES (?, ?, ?, ?)", s.Name, s.Content, s.Parameters, s.ExecutionPermissions)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		
		id, _ := res.LastInsertId()
		s.ID = int(id)
		
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(s)
		return
	} else if r.Method == http.MethodGet {
		rows, err := h.db.Query("SELECT id, name, content, COALESCE(parameters, ''), COALESCE(execution_permissions, '') FROM scripts")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		defer rows.Close()
		
		var scripts []Script
		for rows.Next() {
			var s Script
			if err := rows.Scan(&s.ID, &s.Name, &s.Content, &s.Parameters, &s.ExecutionPermissions); err != nil {
				continue
			}
			scripts = append(scripts, s)
		}
		json.NewEncoder(w).Encode(scripts)
	} else {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) handleScriptByID(w http.ResponseWriter, r *http.Request) {
	idStr := strings.TrimPrefix(r.URL.Path, "/scripts/")
	id, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "Invalid ID", http.StatusBadRequest)
		return
	}
	
	if r.Method == http.MethodGet {
		var s Script
		err := h.db.QueryRow("SELECT id, name, content, COALESCE(parameters, ''), COALESCE(execution_permissions, '') FROM scripts WHERE id = ?", id).Scan(&s.ID, &s.Name, &s.Content, &s.Parameters, &s.ExecutionPermissions)
		if err == sql.ErrNoRows {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		} else if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		
		json.NewEncoder(w).Encode(s)
	} else if r.Method == http.MethodPut {
		var s Script
		if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		
		_, err := h.db.Exec("UPDATE scripts SET name = ?, content = ?, parameters = ?, execution_permissions = ? WHERE id = ?", s.Name, s.Content, s.Parameters, s.ExecutionPermissions, id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		s.ID = id
		json.NewEncoder(w).Encode(s)
	} else if r.Method == http.MethodDelete {
		_, err := h.db.Exec("DELETE FROM scripts WHERE id = ?", id)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	} else {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}
