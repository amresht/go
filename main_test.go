package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"mymodule/linkedlist"
)

func TestWeightTrackerAPI(t *testing.T) {
	// Reset the global list for testing
	weightList = linkedlist.List{}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			addWeightHandler(w, r)
		} else if r.Method == http.MethodGet {
			listWeightsHandler(w, r)
		}
	})

	// Test POST
	reqBody := `{"weight": 75.5}`
	req, err := http.NewRequest("POST", "/weight", bytes.NewBufferString(reqBody))
	if err != nil {
		t.Fatal(err)
	}

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if status := rr.Code; status != http.StatusCreated {
		t.Errorf("handler returned wrong status code: got %v want %v", status, http.StatusCreated)
	}

	// Test GET
	reqGet, err := http.NewRequest("GET", "/weight", nil)
	if err != nil {
		t.Fatal(err)
	}

	rrGet := httptest.NewRecorder()
	handler.ServeHTTP(rrGet, reqGet)

	if status := rrGet.Code; status != http.StatusOK {
		t.Errorf("handler returned wrong status code: got %v want %v", status, http.StatusOK)
	}

	var weights []float64
	if err := json.Unmarshal(rrGet.Body.Bytes(), &weights); err != nil {
		t.Fatalf("Failed to parse GET response: %v", err)
	}

	if len(weights) != 1 || weights[0] != 75.5 {
		t.Errorf("Unexpected weights list: %v", weights)
	}
}
