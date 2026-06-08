package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"mymodule/linkedlist"
)

var weightList linkedlist.List

type WeightReq struct {
	Weight float64 `json:"weight"`
}

func addWeightHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req WeightReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	weightList.Append(req.Weight)
	w.WriteHeader(http.StatusCreated)
	w.Write([]byte(`{"status":"success"}`))
}

func listWeightsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	weights := []float64{}
	current := weightList.Head
	for current != nil {
		if val, ok := current.Info.(float64); ok {
			weights = append(weights, val)
		} else if strVal, ok := current.Info.(string); ok {
			if f, err := strconv.ParseFloat(strVal, 64); err == nil {
				weights = append(weights, f)
			}
		}
		current = current.Next
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(weights)
}

func main() {
	http.HandleFunc("/weight", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			addWeightHandler(w, r)
		} else if r.Method == http.MethodGet {
			listWeightsHandler(w, r)
		} else {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	http.ListenAndServe(":8080", nil)
}
