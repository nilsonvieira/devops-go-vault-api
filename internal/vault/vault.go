package vault

import (
	"devops-go-vault-api/config"
	"fmt"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/gohcl"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/vault/api"
)

func StoreInVault(path string, data map[string]string) error {

	conf := api.DefaultConfig()
	conf.Address = config.VaultAddress

	client, err := api.NewClient(conf)
	if err != nil {
		return err
	}

	client.SetToken(config.VaultToken)

	secretData := map[string]interface{}{
		"data": data,
	}

	_, err = client.Logical().Write(path, secretData)
	return err
}

func getClient() (*api.Client, error) {
	conf := api.DefaultConfig()
	conf.Address = config.VaultAddress // Usa o endereço do Vault do .env

	client, err := api.NewClient(conf)
	if err != nil {
		return nil, err
	}

	client.SetToken(config.VaultToken)

	return client, nil
}

func ListSecrets(path string) ([]string, error) {
	client, err := getClient()
	if err != nil {
		return nil, err
	}

	secret, err := client.Logical().List(path)
	if err != nil {
		return nil, fmt.Errorf("failed to list secrets at path '%s': %v", path, err)
	}

	if secret == nil || secret.Data == nil {
		return []string{}, nil
	}

	if keys, ok := secret.Data["keys"].([]interface{}); ok {
		secretList := []string{}
		for _, key := range keys {
			secretList = append(secretList, key.(string))
		}
		return secretList, nil
	}

	return []string{}, nil
}

// getAuthMountAccessor descobre o accessor de um auth mount via sys/auth.
// mountPath deve ser o caminho do mount, ex: "auth/oidc/".
func getAuthMountAccessor(mountPath string) (string, error) {
	client, err := getClient()
	if err != nil {
		return "", err
	}

	mountPath = strings.TrimPrefix(mountPath, "/")
	mountPath = strings.TrimPrefix(mountPath, "auth/")
	if !strings.HasSuffix(mountPath, "/") {
		mountPath += "/"
	}

	secret, err := client.Logical().Read("sys/auth")
	if err != nil {
		return "", fmt.Errorf("erro ao listar auth mounts: %v", err)
	}
	if secret == nil {
		return "", fmt.Errorf("sem resposta ao listar auth mounts")
	}

	mountInfo, ok := secret.Data[mountPath].(map[string]interface{})
	if !ok {
		return "", fmt.Errorf("mount '%s' não encontrado em sys/auth", mountPath)
	}

	accessor, ok := mountInfo["accessor"].(string)
	if !ok {
		return "", fmt.Errorf("accessor não encontrado para mount '%s'", mountPath)
	}

	return accessor, nil
}

// LookupRealEntity localiza a entity real de um usuário pelo alias vinculado ao auth mount.
// mountPath é o caminho do auth method, ex: "auth/oidc/". O accessor é descoberto dinamicamente.
func LookupRealEntity(aliasName, mountPath string) (string, error) {
	if mountPath == "" {
		return "", fmt.Errorf("VAULT_AUTH_MOUNT_PATH não configurado no .env (ex: auth/oidc/)")
	}

	accessor, err := getAuthMountAccessor(mountPath)
	if err != nil {
		return "", err
	}

	client, err := getClient()
	if err != nil {
		return "", err
	}

	secret, err := client.Logical().Write("identity/lookup/entity", map[string]interface{}{
		"alias_name":           aliasName,
		"alias_mount_accessor": accessor,
	})
	if err != nil {
		return "", fmt.Errorf("erro ao buscar entity pelo alias '%s' (accessor: %s): %v", aliasName, accessor, err)
	}

	if secret == nil {
		return "", nil
	}

	id, ok := secret.Data["id"].(string)
	if !ok {
		return "", fmt.Errorf("entity encontrada mas sem ID válido")
	}

	return id, nil
}

func UpdateEntityPolicies(entityID string, policies []string) error {
	client, err := getClient()
	if err != nil {
		return err
	}

	_, err = client.Logical().Write(fmt.Sprintf("identity/entity/id/%s", entityID), map[string]interface{}{
		"policies": policies,
	})
	if err != nil {
		return fmt.Errorf("falha ao atualizar políticas da entity '%s': %v", entityID, err)
	}
	return nil
}

// ReadEntityPolicies lê a entity pelo ID e retorna as políticas atualmente gravadas.
func ReadEntityPolicies(entityID string) ([]string, error) {
	client, err := getClient()
	if err != nil {
		return nil, err
	}

	secret, err := client.Logical().Read(fmt.Sprintf("identity/entity/id/%s", entityID))
	if err != nil {
		return nil, fmt.Errorf("erro ao ler entity '%s': %v", entityID, err)
	}

	if secret == nil || secret.Data == nil {
		return []string{}, nil
	}

	raw, ok := secret.Data["policies"].([]interface{})
	if !ok {
		return []string{}, nil
	}

	result := make([]string, 0, len(raw))
	for _, p := range raw {
		if s, ok := p.(string); ok {
			result = append(result, s)
		}
	}
	return result, nil
}

func AssignPoliciesToGroup(name string, policies []string) error {
	client, err := getClient()
	if err != nil {
		return err
	}

	_, err = client.Logical().Write("identity/group", map[string]interface{}{
		"name":     name,
		"policies": policies,
		"type":     "internal",
	})
	if err != nil {
		return fmt.Errorf("falha ao associar políticas ao group '%s': %v", name, err)
	}
	return nil
}

// AliasInfo representa um alias de login (auth method) vinculado a uma entity.
type AliasInfo struct {
	Name      string `json:"name"`
	MountPath string `json:"mount_path"`
	MountType string `json:"mount_type"`
}

// EntityPermissions resume um usuário (entity) e suas permissões efetivas.
type EntityPermissions struct {
	ID                string      `json:"id"`
	Name              string      `json:"name"`
	Aliases           []AliasInfo `json:"aliases"`
	DirectPolicies    []string    `json:"direct_policies"`
	Groups            []string    `json:"groups"`
	EffectivePolicies []string    `json:"effective_policies"`
}

// GroupPermissions resume um group de identity e suas policies.
type GroupPermissions struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Policies        []string `json:"policies"`
	MemberEntityIDs []string `json:"member_entity_ids"`
}

// UsersPermissionsReport é o relatório completo de usuários x permissões.
type UsersPermissionsReport struct {
	Entities []EntityPermissions `json:"entities"`
	Groups   []GroupPermissions  `json:"groups"`
}

func listKeys(client *api.Client, path string) ([]string, error) {
	secret, err := client.Logical().List(path)
	if err != nil {
		return nil, fmt.Errorf("failed to list '%s': %v", path, err)
	}
	if secret == nil || secret.Data == nil {
		return []string{}, nil
	}

	keys, ok := secret.Data["keys"].([]interface{})
	if !ok {
		return []string{}, nil
	}

	result := make([]string, 0, len(keys))
	for _, k := range keys {
		if s, ok := k.(string); ok {
			result = append(result, s)
		}
	}
	return result, nil
}

func toStringSlice(v interface{}) []string {
	arr, ok := v.([]interface{})
	if !ok {
		return []string{}
	}
	result := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			result = append(result, s)
		}
	}
	return result
}

func parseAliases(v interface{}) []AliasInfo {
	arr, ok := v.([]interface{})
	if !ok {
		return []AliasInfo{}
	}

	result := make([]AliasInfo, 0, len(arr))
	for _, item := range arr {
		aliasMap, ok := item.(map[string]interface{})
		if !ok {
			continue
		}
		alias := AliasInfo{}
		if s, ok := aliasMap["name"].(string); ok {
			alias.Name = s
		}
		if s, ok := aliasMap["mount_path"].(string); ok {
			alias.MountPath = s
		}
		if s, ok := aliasMap["mount_type"].(string); ok {
			alias.MountType = s
		}
		result = append(result, alias)
	}
	return result
}

// GetUsersPermissions coleta todas as identity entities e groups do Vault,
// resolvendo para cada usuário suas policies diretas e as herdadas via
// grupos (incluindo grupos aninhados, já resolvidos pelo próprio Vault em "group_ids").
func GetUsersPermissions() (*UsersPermissionsReport, error) {
	client, err := getClient()
	if err != nil {
		return nil, err
	}

	groupIDs, err := listKeys(client, "identity/group/id")
	if err != nil {
		return nil, err
	}

	groupsByID := make(map[string]GroupPermissions, len(groupIDs))
	groups := make([]GroupPermissions, 0, len(groupIDs))
	for _, gid := range groupIDs {
		secret, err := client.Logical().Read("identity/group/id/" + gid)
		if err != nil {
			return nil, fmt.Errorf("erro ao ler group '%s': %v", gid, err)
		}
		if secret == nil || secret.Data == nil {
			continue
		}

		name, _ := secret.Data["name"].(string)
		group := GroupPermissions{
			ID:              gid,
			Name:            name,
			Policies:        toStringSlice(secret.Data["policies"]),
			MemberEntityIDs: toStringSlice(secret.Data["member_entity_ids"]),
		}
		groupsByID[gid] = group
		groups = append(groups, group)
	}

	entityIDs, err := listKeys(client, "identity/entity/id")
	if err != nil {
		return nil, err
	}

	entities := make([]EntityPermissions, 0, len(entityIDs))
	for _, eid := range entityIDs {
		secret, err := client.Logical().Read("identity/entity/id/" + eid)
		if err != nil {
			return nil, fmt.Errorf("erro ao ler entity '%s': %v", eid, err)
		}
		if secret == nil || secret.Data == nil {
			continue
		}

		name, _ := secret.Data["name"].(string)
		directPolicies := toStringSlice(secret.Data["policies"])

		memberGroupIDs := toStringSlice(secret.Data["group_ids"])
		if len(memberGroupIDs) == 0 {
			// fallback para Vaults antigos sem o campo combinado "group_ids"
			memberGroupIDs = append(memberGroupIDs, toStringSlice(secret.Data["direct_group_ids"])...)
			memberGroupIDs = append(memberGroupIDs, toStringSlice(secret.Data["inherited_group_ids"])...)
		}

		effective := make(map[string]struct{}, len(directPolicies))
		for _, p := range directPolicies {
			effective[p] = struct{}{}
		}

		groupNames := make([]string, 0, len(memberGroupIDs))
		for _, gid := range memberGroupIDs {
			group, ok := groupsByID[gid]
			if !ok {
				continue
			}
			groupNames = append(groupNames, group.Name)
			for _, p := range group.Policies {
				effective[p] = struct{}{}
			}
		}

		effectivePolicies := make([]string, 0, len(effective))
		for p := range effective {
			effectivePolicies = append(effectivePolicies, p)
		}
		sort.Strings(effectivePolicies)
		sort.Strings(groupNames)

		entities = append(entities, EntityPermissions{
			ID:                eid,
			Name:              name,
			Aliases:           parseAliases(secret.Data["aliases"]),
			DirectPolicies:    directPolicies,
			Groups:            groupNames,
			EffectivePolicies: effectivePolicies,
		})
	}

	return &UsersPermissionsReport{
		Entities: entities,
		Groups:   groups,
	}, nil
}

// PathCapability representa um path e as capabilities concedidas por uma policy.
type PathCapability struct {
	Path         string   `json:"path"`
	Capabilities []string `json:"capabilities"`
}

// policyFile e policyPathBlock são usados apenas para decodificar o HCL das policies do Vault.
type policyFile struct {
	Paths []policyPathBlock `hcl:"path,block"`
}

type policyPathBlock struct {
	Path         string    `hcl:"path,label"`
	Policy       *string   `hcl:"policy,optional"`
	Capabilities *[]string `hcl:"capabilities,optional"`
	Remain       hcl.Body  `hcl:",remain"`
}

// legacyCapabilities converte a sintaxe antiga de policy ("read"/"write"/"sudo"/"deny")
// para a lista equivalente de capabilities.
func legacyCapabilities(policy string) []string {
	switch policy {
	case "read":
		return []string{"read", "list"}
	case "write":
		return []string{"create", "read", "update", "delete", "list"}
	case "sudo":
		return []string{"create", "read", "update", "delete", "list", "sudo"}
	case "deny":
		return []string{"deny"}
	default:
		return []string{policy}
	}
}

// parsePolicyRules faz o parse do HCL de uma policy do Vault e retorna os paths com suas capabilities.
func parsePolicyRules(name, rules string) ([]PathCapability, error) {
	if strings.TrimSpace(rules) == "" {
		return []PathCapability{}, nil
	}

	parser := hclparse.NewParser()
	file, diags := parser.ParseHCL([]byte(rules), name+".hcl")
	if diags.HasErrors() {
		return nil, fmt.Errorf("erro ao parsear policy '%s': %s", name, diags.Error())
	}

	var pf policyFile
	diags = gohcl.DecodeBody(file.Body, nil, &pf)
	if diags.HasErrors() {
		return nil, fmt.Errorf("erro ao decodificar policy '%s': %s", name, diags.Error())
	}

	result := make([]PathCapability, 0, len(pf.Paths))
	for _, p := range pf.Paths {
		var caps []string
		switch {
		case p.Capabilities != nil && len(*p.Capabilities) > 0:
			caps = *p.Capabilities
		case p.Policy != nil:
			caps = legacyCapabilities(*p.Policy)
		default:
			caps = []string{}
		}
		result = append(result, PathCapability{Path: p.Path, Capabilities: caps})
	}
	return result, nil
}

// GetPolicyRules busca no Vault a policy pelo nome e retorna os paths/capabilities que ela concede.
func GetPolicyRules(name string) ([]PathCapability, error) {
	if name == "root" {
		return []PathCapability{{Path: "*", Capabilities: []string{"root (acesso total)"}}}, nil
	}

	client, err := getClient()
	if err != nil {
		return nil, err
	}

	rules, err := client.Sys().GetPolicy(name)
	if err != nil {
		return nil, fmt.Errorf("erro ao buscar policy '%s': %v", name, err)
	}

	return parsePolicyRules(name, rules)
}

// PermissionRow é uma linha "achatada" de permissão: um usuário, uma policy
// que ele possui (direta ou via group) e um path/capabilities concedidos por ela.
type PermissionRow struct {
	EntityID     string   `json:"entity_id"`
	EntityName   string   `json:"entity_name"`
	Aliases      string   `json:"aliases"`
	Groups       string   `json:"groups"`
	Policy       string   `json:"policy"`
	Path         string   `json:"path"`
	Capabilities []string `json:"capabilities"`
}

// GetUsersPermissionsRows monta a tabela achatada de permissões: para cada
// usuário, cada policy efetiva (direta + herdada de grupos) e, para cada
// policy, cada path com suas capabilities.
func GetUsersPermissionsRows() ([]PermissionRow, error) {
	report, err := GetUsersPermissions()
	if err != nil {
		return nil, err
	}

	policyCache := make(map[string][]PathCapability)
	getRules := func(name string) ([]PathCapability, error) {
		if rules, ok := policyCache[name]; ok {
			return rules, nil
		}
		rules, err := GetPolicyRules(name)
		if err != nil {
			return nil, err
		}
		policyCache[name] = rules
		return rules, nil
	}

	rows := make([]PermissionRow, 0)
	for _, entity := range report.Entities {
		aliasParts := make([]string, 0, len(entity.Aliases))
		for _, a := range entity.Aliases {
			aliasParts = append(aliasParts, fmt.Sprintf("%s (%s)", a.Name, a.MountType))
		}
		aliasesStr := strings.Join(aliasParts, ", ")
		groupsStr := strings.Join(entity.Groups, ", ")

		if len(entity.EffectivePolicies) == 0 {
			rows = append(rows, PermissionRow{
				EntityID:   entity.ID,
				EntityName: entity.Name,
				Aliases:    aliasesStr,
				Groups:     groupsStr,
				Policy:     "",
				Path:       "",
			})
			continue
		}

		for _, policyName := range entity.EffectivePolicies {
			rules, err := getRules(policyName)
			if err != nil {
				return nil, err
			}

			if len(rules) == 0 {
				rows = append(rows, PermissionRow{
					EntityID:   entity.ID,
					EntityName: entity.Name,
					Aliases:    aliasesStr,
					Groups:     groupsStr,
					Policy:     policyName,
					Path:       "",
				})
				continue
			}

			for _, rule := range rules {
				rows = append(rows, PermissionRow{
					EntityID:     entity.ID,
					EntityName:   entity.Name,
					Aliases:      aliasesStr,
					Groups:       groupsStr,
					Policy:       policyName,
					Path:         rule.Path,
					Capabilities: rule.Capabilities,
				})
			}
		}
	}

	return rows, nil
}

func DeleteSecret(path string) error {
	client, err := getClient()
	if err != nil {
		return err
	}

	metadataPath := fmt.Sprintf("secret/metadata/%s", path)

	_, err = client.Logical().Delete(metadataPath)
	if err != nil {
		return fmt.Errorf("failed to delete secret at path '%s': %v", path, err)
	}

	return nil
}
