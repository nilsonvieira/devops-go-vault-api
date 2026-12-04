package handler

import (
	"devops-go-vault-api/internal/vault"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// SearchRequest é o corpo aceito nas rotas de busca quando usadas via POST.
// Em GET, os mesmos campos são lidos da query string.
type SearchRequest struct {
	Query      string `json:"query"`
	BasePath   string `json:"base_path,omitempty"`
	Match      string `json:"match,omitempty"`
	MaxResults int    `json:"max_results,omitempty"`
	MaxNodes   int    `json:"max_nodes,omitempty"`
	Reveal     bool   `json:"reveal,omitempty"`
}

func parseBool(value string) bool {
	parsed, err := strconv.ParseBool(strings.TrimSpace(value))
	if err != nil {
		return false
	}
	return parsed
}

func parseInt(value string) int {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return 0
	}
	return parsed
}

// parseSearchOptions aceita a busca tanto por query string (GET) quanto por
// corpo JSON (POST). Valores da query string têm precedência quando presentes.
func parseSearchOptions(r *http.Request) (vault.SearchOptions, error) {
	var req SearchRequest

	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		if r.Body != nil {
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err.Error() != "EOF" {
				return vault.SearchOptions{}, fmt.Errorf("JSON inválido: %v", err)
			}
		}
	}

	q := r.URL.Query()
	if value := q.Get("query"); value != "" {
		req.Query = value
	}
	if value := q.Get("q"); value != "" && req.Query == "" {
		req.Query = value
	}
	if value := q.Get("base_path"); value != "" {
		req.BasePath = value
	}
	if value := q.Get("match"); value != "" {
		req.Match = value
	}
	if value := q.Get("max_results"); value != "" {
		req.MaxResults = parseInt(value)
	}
	if value := q.Get("max_nodes"); value != "" {
		req.MaxNodes = parseInt(value)
	}
	if value := q.Get("reveal"); value != "" {
		req.Reveal = parseBool(value)
	}

	return vault.SearchOptions{
		BasePath:   req.BasePath,
		Query:      req.Query,
		Match:      vault.MatchMode(strings.ToLower(strings.TrimSpace(req.Match))),
		MaxResults: req.MaxResults,
		MaxNodes:   req.MaxNodes,
		Reveal:     req.Reveal,
	}, nil
}

func writeJSON(w http.ResponseWriter, payload interface{}) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(payload); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

// SearchKeyHandler busca pelo nome de uma variável (chave) dentro dos segredos
// e informa em quais paths ela está.
//
//	GET  /searchKey?query=POSTGRES_PASSWORD&base_path=secret
//	POST /searchKey  {"query":"POSTGRES_PASSWORD","base_path":"secret"}
func SearchKeyHandler(w http.ResponseWriter, r *http.Request) {
	opts, err := parseSearchOptions(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	result, err := vault.SearchKeys(opts)
	if err != nil {
		http.Error(w, err.Error(), searchErrorStatus(err))
		return
	}

	writeJSON(w, result)
}

// SearchPathHandler busca por pastas/segredos cujo nome corresponda à query
// (uma aplicação, um squad, um host) e devolve os paths encontrados.
//
//	GET  /searchPath?query=meu-app
//	POST /searchPath  {"query":"meu-app","base_path":"secret/general/dba"}
func SearchPathHandler(w http.ResponseWriter, r *http.Request) {
	opts, err := parseSearchOptions(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	result, err := vault.SearchPaths(opts)
	if err != nil {
		http.Error(w, err.Error(), searchErrorStatus(err))
		return
	}

	writeJSON(w, result)
}

// SearchValueHandler busca pelo conteúdo das variáveis (uma senha, um host, um
// token) e informa path e chave onde o valor aparece. O valor volta mascarado,
// a menos que reveal=true seja informado.
//
//	GET  /searchValue?query=senha-123&match=exact
//	POST /searchValue  {"query":"senha-123","match":"exact","reveal":true}
func SearchValueHandler(w http.ResponseWriter, r *http.Request) {
	opts, err := parseSearchOptions(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	result, err := vault.SearchValues(opts)
	if err != nil {
		http.Error(w, err.Error(), searchErrorStatus(err))
		return
	}

	writeJSON(w, result)
}

// searchErrorStatus separa erro de entrada (400) de falha de execução (500).
func searchErrorStatus(err error) int {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "é obrigatório"),
		strings.Contains(msg, "match inválido"),
		strings.Contains(msg, "expressão regular inválida"):
		return http.StatusBadRequest
	default:
		return http.StatusInternalServerError
	}
}
