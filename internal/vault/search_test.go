package vault

import (
	"devops-go-vault-api/config"
	"fmt"
	"os"
	"testing"
)

func TestSplitMount(t *testing.T) {
	cases := []struct {
		in          string
		wantMount   string
		wantRelPath string
	}{
		{"", "secret", ""},
		{"secret", "secret", ""},
		{"secret/", "secret", ""},
		{"/secret//general//dba/", "secret", "general/dba"},
		{"secret/data/general/dba", "secret", "general/dba"},
		{"secret/metadata/users/gm12345", "secret", "users/gm12345"},
		{"kv1/apps/legado", "kv1", "apps/legado"},
	}

	for _, c := range cases {
		mount, rel := splitMount(c.in)
		if mount != c.wantMount || rel != c.wantRelPath {
			t.Errorf("splitMount(%q) = (%q, %q); esperado (%q, %q)", c.in, mount, rel, c.wantMount, c.wantRelPath)
		}
	}
}

func TestKVPaths(t *testing.T) {
	if got := kvListPath("secret", true, "users/gm12345"); got != "secret/metadata/users/gm12345" {
		t.Errorf("kvListPath v2 = %q", got)
	}
	if got := kvListPath("kv1", false, "apps"); got != "kv1/apps" {
		t.Errorf("kvListPath v1 = %q", got)
	}
	if got := kvDataPath("secret", true, "legacy/app"); got != "secret/data/legacy/app" {
		t.Errorf("kvDataPath v2 = %q", got)
	}
	if got := kvDataPath("kv1", false, "legacy/app"); got != "kv1/legacy/app" {
		t.Errorf("kvDataPath v1 = %q", got)
	}
	if got := kvLogicalPath("secret", ""); got != "secret" {
		t.Errorf("kvLogicalPath sem rel = %q", got)
	}
}

func TestMaskValue(t *testing.T) {
	cases := map[string]string{
		"":                "",
		"abc":             "***",
		"123456":          "******",
		"Senha@Antiga123": "Se***********23",
	}

	for in, want := range cases {
		if got := maskValue(in); got != want {
			t.Errorf("maskValue(%q) = %q; esperado %q", in, got, want)
		}
	}

	long := maskValue("uma-senha-muito-muito-muito-longa-mesmo")
	if len(long) > 2+maxMaskStars+2 {
		t.Errorf("maskValue não limitou o tamanho: %q", long)
	}
}

func TestMatcher(t *testing.T) {
	contains, err := newMatcher("password", MatchContains)
	if err != nil {
		t.Fatal(err)
	}
	if !contains.matches("POSTGRES_PASSWORD") {
		t.Error("contains deveria ignorar caixa")
	}
	if contains.matches("API_KEY") {
		t.Error("contains casou indevidamente")
	}

	exact, _ := newMatcher("Senha@123", MatchExact)
	if !exact.matches("Senha@123") {
		t.Error("exact deveria casar valor idêntico")
	}
	if exact.matches("senha@123") {
		t.Error("exact não deveria ignorar caixa")
	}

	regex, err := newMatcher(`^(POSTGRES|ORACLE)_HOST$`, MatchRegex)
	if err != nil {
		t.Fatal(err)
	}
	if !regex.matches("ORACLE_HOST") || regex.matches("ORACLE_HOSTNAME") {
		t.Error("regex não aplicou a âncora")
	}

	if _, err := newMatcher("[", MatchRegex); err == nil {
		t.Error("regex inválida deveria retornar erro")
	}
}

func TestSearchOptionsNormalize(t *testing.T) {
	opts := SearchOptions{Query: "  POSTGRES_PASSWORD  "}
	if err := opts.normalize(); err != nil {
		t.Fatal(err)
	}
	if opts.Query != "POSTGRES_PASSWORD" || opts.BasePath != defaultSearchMount ||
		opts.Match != MatchContains || opts.MaxResults != defaultMaxResults || opts.MaxNodes != defaultMaxNodes {
		t.Errorf("defaults não aplicados: %+v", opts)
	}

	empty := SearchOptions{Query: "   "}
	if err := empty.normalize(); err == nil {
		t.Error("query vazia deveria falhar")
	}

	bad := SearchOptions{Query: "x", Match: "foo"}
	if err := bad.normalize(); err == nil {
		t.Error("match inválido deveria falhar")
	}
}

// TestSearchAgainstVault exercita as três buscas contra um Vault real.
// Rode com: VAULT_TEST_ADDRESS=http://127.0.0.1:8201 VAULT_TEST_TOKEN=root go test -race ./internal/vault
func TestSearchAgainstVault(t *testing.T) {
	address := os.Getenv("VAULT_TEST_ADDRESS")
	token := os.Getenv("VAULT_TEST_TOKEN")
	if address == "" || token == "" {
		t.Skip("VAULT_TEST_ADDRESS/VAULT_TEST_TOKEN não definidos")
	}

	config.VaultAddress = address
	config.VaultToken = token

	base := os.Getenv("VAULT_TEST_BASE_PATH")
	if base == "" {
		base = "secret"
	}

	keys, err := SearchKeys(SearchOptions{BasePath: base, Query: "PASSWORD"})
	if err != nil {
		t.Fatalf("SearchKeys: %v", err)
	}
	t.Logf("SearchKeys: %d segredos lidos, %d ocorrências", keys.SecretsScanned, keys.Total)
	for _, hit := range keys.Hits {
		if hit.Value != "" {
			t.Errorf("valor exposto sem Reveal em %s/%s", hit.Path, hit.Key)
		}
	}

	paths, err := SearchPaths(SearchOptions{BasePath: base, Query: "app"})
	if err != nil {
		t.Fatalf("SearchPaths: %v", err)
	}
	t.Logf("SearchPaths: %d nós, %d ocorrências", paths.NodesScanned, paths.Total)

	values, err := SearchValues(SearchOptions{BasePath: base, Query: "exemplo.com"})
	if err != nil {
		t.Fatalf("SearchValues: %v", err)
	}
	t.Logf("SearchValues: %d segredos lidos, %d ocorrências", values.SecretsScanned, values.Total)

	limited, err := SearchValues(SearchOptions{BasePath: base, Query: "exemplo.com", MaxResults: 1})
	if err != nil {
		t.Fatalf("SearchValues com limite: %v", err)
	}
	if values.Total > 1 && (limited.Total != 1 || !limited.Truncated) {
		t.Errorf("limite não respeitado: total=%d truncated=%v", limited.Total, limited.Truncated)
	}

	fmt.Fprintln(os.Stderr, "busca executada contra", address)
}
