package vault

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/hashicorp/vault/api"
)

// MatchMode define como a query informada é comparada com os dados do Vault.
type MatchMode string

const (
	// MatchContains faz comparação parcial, sem diferenciar maiúsculas de minúsculas.
	MatchContains MatchMode = "contains"
	// MatchExact exige igualdade literal.
	MatchExact MatchMode = "exact"
	// MatchRegex trata a query como expressão regular (sintaxe Go/RE2).
	MatchRegex MatchMode = "regex"
)

const (
	defaultSearchMount   = "secret"
	defaultMaxResults    = 500
	defaultMaxNodes      = 20000
	searchWorkers        = 8
	maxSecretsPerPathHit = 200
	maxMaskStars         = 16
)

// SearchOptions são os parâmetros comuns às três buscas.
type SearchOptions struct {
	// BasePath é onde a varredura começa (ex: "secret", "secret/general/dba").
	// Aceita o caminho com ou sem "data/" e "metadata/".
	BasePath string
	// Query é o termo buscado (nome de variável, nome de app/path ou valor).
	Query string
	// Match é o modo de comparação. Padrão: contains.
	Match MatchMode
	// MaxResults limita a quantidade de ocorrências retornadas. Padrão: 500.
	MaxResults int
	// MaxNodes limita quantos nós (pastas + segredos) são percorridos. Padrão: 20000.
	MaxNodes int
	// Reveal expõe o valor em claro no resultado. Padrão: false (valor mascarado).
	Reveal bool
}

func (o *SearchOptions) normalize() error {
	o.Query = strings.TrimSpace(o.Query)
	if o.Query == "" {
		return fmt.Errorf("parâmetro 'query' é obrigatório")
	}

	if strings.TrimSpace(o.BasePath) == "" {
		o.BasePath = defaultSearchMount
	}

	if o.Match == "" {
		o.Match = MatchContains
	}
	switch o.Match {
	case MatchContains, MatchExact, MatchRegex:
	default:
		return fmt.Errorf("match inválido: '%s' (use 'contains', 'exact' ou 'regex')", o.Match)
	}

	if o.MaxResults <= 0 {
		o.MaxResults = defaultMaxResults
	}
	if o.MaxNodes <= 0 {
		o.MaxNodes = defaultMaxNodes
	}
	return nil
}

// SearchSummary descreve a execução da busca, para dar contexto ao resultado.
type SearchSummary struct {
	BasePath       string    `json:"base_path"`
	Mount          string    `json:"mount"`
	KVVersion      int       `json:"kv_version"`
	Query          string    `json:"query"`
	Match          MatchMode `json:"match"`
	NodesScanned   int       `json:"nodes_scanned"`
	SecretsScanned int       `json:"secrets_scanned"`
	Total          int       `json:"total"`
	Truncated      bool      `json:"truncated"`
}

// KeyHit é a ocorrência de um nome de variável (chave) dentro de um segredo.
type KeyHit struct {
	Path    string `json:"path"`
	APIPath string `json:"api_path"`
	Key     string `json:"key"`
	Value   string `json:"value,omitempty"`
	Masked  string `json:"masked_value,omitempty"`
}

// KeySearchResult é a resposta da busca por nome de variável.
type KeySearchResult struct {
	SearchSummary
	Hits []KeyHit `json:"hits"`
}

// PathHit é a ocorrência de uma pasta (app, squad, host...) ou de um segredo.
type PathHit struct {
	Path        string   `json:"path"`
	APIPath     string   `json:"api_path"`
	Type        string   `json:"type"`
	Secrets     []string `json:"secrets,omitempty"`
	SecretCount int      `json:"secret_count"`
}

// PathSearchResult é a resposta da busca por path/aplicação.
type PathSearchResult struct {
	SearchSummary
	Hits []PathHit `json:"hits"`
}

// ValueHit é a ocorrência de um valor (senha, host, token...) dentro de uma variável.
type ValueHit struct {
	Path    string `json:"path"`
	APIPath string `json:"api_path"`
	Key     string `json:"key"`
	Masked  string `json:"masked_value"`
	Value   string `json:"value,omitempty"`
}

// ValueSearchResult é a resposta da busca por valor.
type ValueSearchResult struct {
	SearchSummary
	Hits []ValueHit `json:"hits"`
}

type matcher struct {
	mode  MatchMode
	raw   string
	lower string
	re    *regexp.Regexp
}

func newMatcher(query string, mode MatchMode) (*matcher, error) {
	m := &matcher{mode: mode, raw: query, lower: strings.ToLower(query)}
	if mode == MatchRegex {
		re, err := regexp.Compile(query)
		if err != nil {
			return nil, fmt.Errorf("expressão regular inválida: %v", err)
		}
		m.re = re
	}
	return m, nil
}

func (m *matcher) matches(s string) bool {
	switch m.mode {
	case MatchExact:
		return s == m.raw
	case MatchRegex:
		return m.re.MatchString(s)
	default:
		return strings.Contains(strings.ToLower(s), m.lower)
	}
}

// kvNode é um nó da árvore do KV: uma pasta ou um segredo, em caminho relativo ao mount.
type kvNode struct {
	Rel    string
	Folder bool
}

// splitMount separa o mount (primeiro segmento) do caminho relativo, descartando
// os prefixos "data/" e "metadata/" usados pelo KV v2.
func splitMount(basePath string) (mount, rel string) {
	p := strings.Trim(normalizePathSlashes(basePath), "/")
	if p == "" {
		p = defaultSearchMount
	}

	parts := strings.SplitN(p, "/", 2)
	mount = parts[0]
	if len(parts) == 2 {
		rel = parts[1]
	}

	rel = strings.TrimPrefix(rel, "data/")
	rel = strings.TrimPrefix(rel, "metadata/")
	rel = strings.Trim(rel, "/")
	return mount, rel
}

// isKVv2 descobre se o mount é KV versão 2. Usa sys/internal/ui/mounts, que é
// legível por qualquer token autenticado, com fallback para sys/mounts e, por
// último, para um teste de listagem em "<mount>/metadata".
func isKVv2(client *api.Client, mount string) bool {
	readVersion := func(path string) (string, bool) {
		secret, err := client.Logical().Read(path)
		if err != nil || secret == nil || secret.Data == nil {
			return "", false
		}

		data := secret.Data
		if inner, ok := data["data"].(map[string]interface{}); ok {
			data = inner
		}

		options, ok := data["options"].(map[string]interface{})
		if !ok {
			return "", false
		}
		version, ok := options["version"].(string)
		return version, ok
	}

	if version, ok := readVersion("sys/internal/ui/mounts/" + mount); ok {
		return version == "2"
	}
	if version, ok := readVersion("sys/mounts/" + mount); ok {
		return version == "2"
	}

	if secret, err := client.Logical().List(mount + "/metadata"); err == nil && secret != nil {
		return true
	}
	return false
}

func kvVersionNumber(v2 bool) int {
	if v2 {
		return 2
	}
	return 1
}

// kvListPath monta o caminho usado para listar (metadata no KV v2).
func kvListPath(mount string, v2 bool, rel string) string {
	if v2 {
		return normalizePathSlashes(fmt.Sprintf("%s/metadata/%s", mount, rel))
	}
	return normalizePathSlashes(fmt.Sprintf("%s/%s", mount, rel))
}

// kvDataPath monta o caminho usado para ler/escrever o segredo (data no KV v2).
func kvDataPath(mount string, v2 bool, rel string) string {
	if v2 {
		return normalizePathSlashes(fmt.Sprintf("%s/data/%s", mount, rel))
	}
	return normalizePathSlashes(fmt.Sprintf("%s/%s", mount, rel))
}

// kvLogicalPath monta o caminho lógico, como usado no CLI (vault kv get <path>).
func kvLogicalPath(mount, rel string) string {
	return strings.TrimSuffix(normalizePathSlashes(fmt.Sprintf("%s/%s", mount, rel)), "/")
}

// collectNodes percorre a árvore do KV a partir de rel e devolve todas as
// pastas e segredos encontrados, em ordem de caminho. Erros de listagem em um
// ramo (tipicamente falta de permissão) são ignorados para não abortar a busca.
func collectNodes(client *api.Client, mount string, v2 bool, rel string, maxNodes int) []kvNode {
	nodes := make([]kvNode, 0, 64)
	visited := make(map[string]bool)

	var walk func(string)
	walk = func(cur string) {
		if len(nodes) >= maxNodes || visited[cur] {
			return
		}
		visited[cur] = true

		secret, err := client.Logical().List(kvListPath(mount, v2, cur))
		if err != nil || secret == nil || secret.Data == nil {
			return
		}

		keys, ok := secret.Data["keys"].([]interface{})
		if !ok {
			return
		}

		for _, raw := range keys {
			key, ok := raw.(string)
			if !ok || key == "" {
				continue
			}
			if len(nodes) >= maxNodes {
				return
			}

			folder := strings.HasSuffix(key, "/")
			child := strings.Trim(normalizePathSlashes(cur+"/"+strings.TrimSuffix(key, "/")), "/")
			nodes = append(nodes, kvNode{Rel: child, Folder: folder})

			if folder {
				walk(child)
			}
		}
	}

	walk(rel)

	// base_path aponta direto para um segredo (não é pasta).
	if len(nodes) == 0 && rel != "" {
		if secret, err := client.Logical().Read(kvDataPath(mount, v2, rel)); err == nil && secret != nil && secret.Data != nil {
			nodes = append(nodes, kvNode{Rel: rel, Folder: false})
		}
	}

	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Rel < nodes[j].Rel })
	return nodes
}

// readSecretData lê um segredo e devolve o mapa de dados, já tratando KV v1 e v2.
func readSecretData(client *api.Client, mount string, v2 bool, rel string) map[string]interface{} {
	secret, err := client.Logical().Read(kvDataPath(mount, v2, rel))
	if err != nil || secret == nil || secret.Data == nil {
		return nil
	}

	if data, ok := secret.Data["data"].(map[string]interface{}); ok {
		return data
	}
	return secret.Data
}

// scanSecrets lê em paralelo todos os segredos informados e entrega cada um ao
// callback visit, que é sempre chamado de forma serializada. Retornar false em
// visit interrompe a varredura (limite de resultados atingido).
func scanSecrets(client *api.Client, mount string, v2 bool, nodes []kvNode, visit func(rel string, data map[string]interface{}) bool) int {
	jobs := make(chan string)
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		scanned int
		stop    bool
	)

	stopped := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return stop
	}

	for i := 0; i < searchWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for rel := range jobs {
				if stopped() {
					continue
				}

				data := readSecretData(client, mount, v2, rel)

				mu.Lock()
				scanned++
				if !stop && data != nil {
					if !visit(rel, data) {
						stop = true
					}
				}
				mu.Unlock()
			}
		}()
	}

	for _, node := range nodes {
		if node.Folder {
			continue
		}
		if stopped() {
			break
		}
		jobs <- node.Rel
	}
	close(jobs)
	wg.Wait()

	return scanned
}

// valueAsString normaliza qualquer valor do segredo para texto comparável.
func valueAsString(v interface{}) string {
	switch typed := v.(type) {
	case nil:
		return ""
	case string:
		return typed
	case fmt.Stringer:
		return typed.String()
	default:
		if encoded, err := json.Marshal(typed); err == nil {
			return string(encoded)
		}
		return fmt.Sprintf("%v", typed)
	}
}

// maskValue esconde o conteúdo sensível, preservando apenas um indício do valor.
func maskValue(v string) string {
	runes := []rune(v)
	n := len(runes)
	if n == 0 {
		return ""
	}

	stars := n
	if n > 6 {
		stars = n - 4
	}
	if stars > maxMaskStars {
		stars = maxMaskStars
	}

	if n <= 6 {
		return strings.Repeat("*", stars)
	}
	return fmt.Sprintf("%s%s%s", string(runes[:2]), strings.Repeat("*", stars), string(runes[n-2:]))
}

// searchContext prepara cliente, mount, versão do KV e matcher para as buscas.
type searchContext struct {
	client  *api.Client
	mount   string
	v2      bool
	rel     string
	matcher *matcher
	summary SearchSummary
}

func newSearchContext(opts *SearchOptions) (*searchContext, error) {
	if err := opts.normalize(); err != nil {
		return nil, err
	}

	client, err := getClient()
	if err != nil {
		return nil, err
	}

	m, err := newMatcher(opts.Query, opts.Match)
	if err != nil {
		return nil, err
	}

	mount, rel := splitMount(opts.BasePath)
	v2 := isKVv2(client, mount)

	return &searchContext{
		client:  client,
		mount:   mount,
		v2:      v2,
		rel:     rel,
		matcher: m,
		summary: SearchSummary{
			BasePath:  kvLogicalPath(mount, rel),
			Mount:     mount,
			KVVersion: kvVersionNumber(v2),
			Query:     opts.Query,
			Match:     opts.Match,
		},
	}, nil
}

// SearchKeys busca pelo NOME de uma variável (ex: "POSTGRES_PASSWORD") e
// devolve em quais segredos ela existe.
func SearchKeys(opts SearchOptions) (*KeySearchResult, error) {
	ctx, err := newSearchContext(&opts)
	if err != nil {
		return nil, err
	}

	nodes := collectNodes(ctx.client, ctx.mount, ctx.v2, ctx.rel, opts.MaxNodes)
	hits := make([]KeyHit, 0, 16)
	truncated := false

	scanned := scanSecrets(ctx.client, ctx.mount, ctx.v2, nodes, func(rel string, data map[string]interface{}) bool {
		keys := make([]string, 0, len(data))
		for key := range data {
			keys = append(keys, key)
		}
		sort.Strings(keys)

		for _, key := range keys {
			if !ctx.matcher.matches(key) {
				continue
			}

			hit := KeyHit{
				Path:    kvLogicalPath(ctx.mount, rel),
				APIPath: kvDataPath(ctx.mount, ctx.v2, rel),
				Key:     key,
			}
			value := valueAsString(data[key])
			if opts.Reveal {
				hit.Value = value
			} else {
				hit.Masked = maskValue(value)
			}
			hits = append(hits, hit)

			if len(hits) >= opts.MaxResults {
				truncated = true
				return false
			}
		}
		return true
	})

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Path == hits[j].Path {
			return hits[i].Key < hits[j].Key
		}
		return hits[i].Path < hits[j].Path
	})

	summary := ctx.summary
	summary.NodesScanned = len(nodes)
	summary.SecretsScanned = scanned
	summary.Total = len(hits)
	summary.Truncated = truncated

	return &KeySearchResult{SearchSummary: summary, Hits: hits}, nil
}

// SearchPaths busca por um nome de pasta/segredo (ex: uma aplicação, um squad,
// um host) e devolve os paths correspondentes. Quando a ocorrência é uma pasta,
// os segredos contidos nela são listados.
func SearchPaths(opts SearchOptions) (*PathSearchResult, error) {
	ctx, err := newSearchContext(&opts)
	if err != nil {
		return nil, err
	}

	nodes := collectNodes(ctx.client, ctx.mount, ctx.v2, ctx.rel, opts.MaxNodes)

	hits := make([]PathHit, 0, 16)
	truncated := false

	for _, node := range nodes {
		segment := node.Rel
		if idx := strings.LastIndex(segment, "/"); idx >= 0 {
			segment = segment[idx+1:]
		}

		if !ctx.matcher.matches(segment) && !ctx.matcher.matches(node.Rel) {
			continue
		}

		hit := PathHit{
			Path: kvLogicalPath(ctx.mount, node.Rel),
			Type: "secret",
		}

		if node.Folder {
			hit.Type = "folder"
			hit.APIPath = kvListPath(ctx.mount, ctx.v2, node.Rel)

			prefix := node.Rel + "/"
			for _, child := range nodes {
				if child.Folder || !strings.HasPrefix(child.Rel, prefix) {
					continue
				}
				hit.SecretCount++
				if len(hit.Secrets) < maxSecretsPerPathHit {
					hit.Secrets = append(hit.Secrets, kvDataPath(ctx.mount, ctx.v2, child.Rel))
				}
			}
		} else {
			hit.APIPath = kvDataPath(ctx.mount, ctx.v2, node.Rel)
			hit.SecretCount = 1
			hit.Secrets = []string{hit.APIPath}
		}

		hits = append(hits, hit)
		if len(hits) >= opts.MaxResults {
			truncated = true
			break
		}
	}

	summary := ctx.summary
	summary.NodesScanned = len(nodes)
	summary.Total = len(hits)
	summary.Truncated = truncated

	return &PathSearchResult{SearchSummary: summary, Hits: hits}, nil
}

// SearchValues busca pelo CONTEÚDO das variáveis (ex: uma senha, um host, um
// token) e devolve em qual segredo e em qual chave o valor aparece. Por padrão
// o valor volta mascarado; use Reveal para obtê-lo em claro.
func SearchValues(opts SearchOptions) (*ValueSearchResult, error) {
	ctx, err := newSearchContext(&opts)
	if err != nil {
		return nil, err
	}

	nodes := collectNodes(ctx.client, ctx.mount, ctx.v2, ctx.rel, opts.MaxNodes)
	hits := make([]ValueHit, 0, 16)
	truncated := false

	scanned := scanSecrets(ctx.client, ctx.mount, ctx.v2, nodes, func(rel string, data map[string]interface{}) bool {
		keys := make([]string, 0, len(data))
		for key := range data {
			keys = append(keys, key)
		}
		sort.Strings(keys)

		for _, key := range keys {
			value := valueAsString(data[key])
			if value == "" || !ctx.matcher.matches(value) {
				continue
			}

			hit := ValueHit{
				Path:    kvLogicalPath(ctx.mount, rel),
				APIPath: kvDataPath(ctx.mount, ctx.v2, rel),
				Key:     key,
				Masked:  maskValue(value),
			}
			if opts.Reveal {
				hit.Value = value
			}
			hits = append(hits, hit)

			if len(hits) >= opts.MaxResults {
				truncated = true
				return false
			}
		}
		return true
	})

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Path == hits[j].Path {
			return hits[i].Key < hits[j].Key
		}
		return hits[i].Path < hits[j].Path
	})

	summary := ctx.summary
	summary.NodesScanned = len(nodes)
	summary.SecretsScanned = scanned
	summary.Total = len(hits)
	summary.Truncated = truncated

	return &ValueSearchResult{SearchSummary: summary, Hits: hits}, nil
}
