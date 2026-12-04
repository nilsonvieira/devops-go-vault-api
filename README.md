# DevOps Vault API

Uma API em Go para gerenciamento avançado de segredos no HashiCorp Vault. Esta ferramenta permite diversas operações relacionadas a segredos, incluindo armazenamento, conversão de formatos, decodificação, gerenciamento de credenciais de banco de dados e busca recursiva com substituição de senhas.

## Funcionalidades

- **Armazenamento de Segredos**: Armazene dados estruturados no Vault
- **Conversão de Formatos**: Converta YAMLs para diferentes formatos compatíveis com o Vault
- **Decodificação de Segredos**: Decodifique segredos base64 do Kubernetes
- **Gerenciamento de Credenciais de DB**: Geração de estruturas específicas para credenciais de banco de dados
- **Deleção de Segredos**: Remova segredos de forma segura do Vault
- **Conversão JSON→Vault**: Transforme estruturas JSON para o formato do Vault
- **Busca e Substituição Recursiva**: Encontre e substitua senhas específicas em toda a estrutura de segredos do Vault
- **Busca por Variável, Path ou Valor**: Descubra em que segredos uma variável existe, quais paths pertencem a uma aplicação e onde um valor (senha, host, token) está gravado

## Requisitos

- Go 1.22+
- HashiCorp Vault 1.16.1+
- Token de acesso ao Vault com permissões adequadas

## Instalação e Configuração

### Usando Go

1. Clone o repositório:
   ```bash
   git clone https://github.com/seu-usuario/devops-go-vault-api.git
   cd devops-go-vault-api
   ```

2. Instale as dependências:
   ```bash
   go mod download
   ```

3. Configure as variáveis de ambiente:
   ```bash
   cp env_template .env
   # Edite o arquivo .env com suas configurações
   ```

4. Execute a aplicação:
   ```bash
   go run cmd/server/main.go
   ```

### Usando Docker

1. Construa a imagem:
   ```bash
   docker build -t devops-go-vault-api .
   ```

2. Execute o container:
   ```bash
   docker run -p 8080:8080 --env-file .env devops-go-vault-api
   ```

## Endpoints da API

### 1. Armazenar Dados no Vault

**Endpoint:** `POST /sendVault`

Armazena um ou mais segredos no Vault.

**Corpo da requisição:**
```json
[
   {
      "path": "secret/data/meu-servico/config",
      "data": {
         "api_key": "chave123",
         "ambiente": "producao",
         "timeout": "30s"
      }
   }
]
```

### 2. Converter YAML para Diferentes Formatos

**Endpoint:** `POST /convert`

Converte um YAML para diversos formatos úteis em diferentes contextos.

**Corpo da requisição (formato YAML):**
```yaml
database:
   username: admin
   password: senha123
   host: db.exemplo.com
   port: 5432
```

### 3. Decodificar Segredos do Kubernetes

**Endpoint:** `POST /decSecret`

Decodifica segredos do Kubernetes que estão em formato Base64.

**Corpo da requisição (formato YAML):**
```yaml
data:
   username: YWRtaW4=
   password: c2VuaGExMjM=
```

### 4. Gerar Estruturas para Banco de Dados

**Endpoint:** `POST /generate`

Gera estruturas de configuração para diferentes tipos de banco de dados.

**Corpo da requisição:**
```json
{
   "dbInfo": {
      "username": "admin",
      "password": "senha123",
      "host": "db.exemplo.com",
      "port": "5432"
   },
   "host": "db.exemplo.com",
   "sgbd": "postgres",
   "application": "meu-app"
}
```

### 5. Deletar Segredos

**Endpoint:** `DELETE /deleteSecret`

Remove segredos do Vault.

**Corpo da requisição:**
```json
{
   "path": "secret/data/meu-servico/config"
}
```

### 6. Converter JSON para Formato Vault

**Endpoint:** `POST /jsonToVaultJson`

Converte configurações de bancos de dados para o formato do Vault.

**Corpo da requisição:**
```json
[
   {
      "POSTGRES_HOST": "db.exemplo.com",
      "POSTGRES_PORT": "5432",
      "POSTGRES_USERNAME": "admin",
      "POSTGRES_PASSWORD": "senha123"
   }
]
```

**Parâmetros de query:**
- `application`: Nome da aplicação (ex: `meu-app`)

### 7. Buscar e Atualizar Senhas Recursivamente

**Endpoint:** `POST /updatePassword`

Busca recursivamente no Vault por senhas específicas e, dependendo do modo, lista ou substitui as ocorrências. A API navega automaticamente por toda a estrutura de diretórios do Vault, identifica o formato correto dos segredos e processa as senhas que correspondam exatamente ao valor especificado.

**Corpo da requisição:**
```json
{
  "base_path": "secret/caminho/base",
  "old_password": "senha-antiga-exata",
  "new_password": "nova-senha-segura",
  "mode": "list"
}
```

**Parâmetros:**
- `base_path`: O caminho base para iniciar a busca (ex: "secret/minha-app")
- `old_password`: A senha exata que você deseja encontrar
- `new_password`: A nova senha a ser aplicada (obrigatório apenas no modo "edit")
- `mode`: O modo de operação (padrão: "list")
   - `list`: Apenas lista as ocorrências sem fazer alterações
   - `edit`: Encontra e substitui as ocorrências pela nova senha

**Exemplo de resposta em modo "list":**
```json
{
  "success": true,
  "message": "Encontradas 3 ocorrências da senha (modo: apenas listagem)",
  "mode": "list",
  "updates": [
    {
      "path": "secret/data/minha-app/segredo1",
      "key": "password"
    },
    {
      "path": "secret/data/minha-app/subpasta/segredo2",
      "key": "api_key"
    },
    {
      "path": "secret/data/minha-app/config/db",
      "key": "senha"
    }
  ]
}
```

**Exemplo de resposta em modo "edit":**
```json
{
  "success": true,
  "message": "Atualizadas 3 ocorrências da senha",
  "mode": "edit",
  "updates": [
    {
      "path": "secret/data/minha-app/segredo1",
      "key": "password"
    },
    {
      "path": "secret/data/minha-app/subpasta/segredo2",
      "key": "api_key"
    },
    {
      "path": "secret/data/minha-app/config/db",
      "key": "senha"
    }
  ]
}
```

### 8. Buscar por Nome de Variável

**Endpoint:** `GET /searchKey` ou `POST /searchKey`

Procura o **nome de uma variável** (chave do segredo) em toda a árvore do Vault e informa em quais paths ela existe. Útil para responder "onde está a `POSTGRES_PASSWORD`?".

```bash
curl "http://localhost:8080/searchKey?query=POSTGRES_PASSWORD"
```

```bash
curl -X POST http://localhost:8080/searchKey \
  -H "Content-Type: application/json" \
  -d '{"query": "POSTGRES_PASSWORD", "base_path": "secret/general/dba"}'
```

**Resposta:**
```json
{
  "base_path": "secret",
  "mount": "secret",
  "kv_version": 2,
  "query": "POSTGRES_PASSWORD",
  "match": "contains",
  "nodes_scanned": 21,
  "secrets_scanned": 6,
  "total": 2,
  "truncated": false,
  "hits": [
    {
      "path": "secret/general/dba/postgres/db01.exemplo.com/meu-app",
      "api_path": "secret/data/general/dba/postgres/db01.exemplo.com/meu-app",
      "key": "POSTGRES_PASSWORD",
      "masked_value": "Se***********23"
    },
    {
      "path": "secret/users/gm12345/meu-app/prod",
      "api_path": "secret/data/users/gm12345/meu-app/prod",
      "key": "POSTGRES_PASSWORD",
      "masked_value": "Se***********23"
    }
  ]
}
```

### 9. Buscar por Path / Aplicação

**Endpoint:** `GET /searchPath` ou `POST /searchPath`

Procura **pastas e segredos cujo nome corresponda à query** (uma aplicação, um squad, um host, um GMID) e devolve os paths encontrados. Quando a ocorrência é uma pasta, os segredos contidos nela são listados em `secrets`, já no formato `api_path` aceito pelas outras rotas (`/sendVault`, `/deleteSecret`, `/updatePassword`).

```bash
curl "http://localhost:8080/searchPath?query=meu-app"
```

**Resposta (trecho):**
```json
{
  "query": "meu-app",
  "total": 5,
  "hits": [
    {
      "path": "secret/general/dba/postgres/db01.exemplo.com/meu-app",
      "api_path": "secret/data/general/dba/postgres/db01.exemplo.com/meu-app",
      "type": "secret",
      "secrets": ["secret/data/general/dba/postgres/db01.exemplo.com/meu-app"],
      "secret_count": 1
    },
    {
      "path": "secret/users/gm12345/meu-app",
      "api_path": "secret/metadata/users/gm12345/meu-app",
      "type": "folder",
      "secrets": ["secret/data/users/gm12345/meu-app/prod"],
      "secret_count": 1
    }
  ]
}
```

Esta rota só lista a árvore, não lê o conteúdo dos segredos — é a mais rápida das três.

### 10. Buscar por Valor (senha, host, token)

**Endpoint:** `GET /searchValue` ou `POST /searchValue`

Procura pelo **conteúdo das variáveis** e informa o path e a chave onde o valor aparece. É o caminho para descobrir onde uma senha está reaproveitada antes de rotacioná-la.

Por padrão o valor volta **mascarado** (`masked_value`); passe `reveal=true` para obtê-lo em claro.

```bash
# senha exata (equivalente ao /updatePassword em modo list, mas sem escrever nada)
curl -X POST http://localhost:8080/searchValue \
  -H "Content-Type: application/json" \
  -d '{"query": "senha-antiga-exata", "match": "exact"}'

# qualquer segredo que aponte para um host
curl "http://localhost:8080/searchValue?query=db01.exemplo.com"
```

**Resposta:**
```json
{
  "query": "senha-antiga-exata",
  "match": "exact",
  "secrets_scanned": 6,
  "total": 2,
  "truncated": false,
  "hits": [
    {
      "path": "secret/general/dba/postgres/db01.exemplo.com/meu-app",
      "api_path": "secret/data/general/dba/postgres/db01.exemplo.com/meu-app",
      "key": "POSTGRES_PASSWORD",
      "masked_value": "se***********ta"
    },
    {
      "path": "secret/outra-app/config/db",
      "api_path": "secret/data/outra-app/config/db",
      "key": "senha",
      "masked_value": "se***********ta"
    }
  ]
}
```

### Parâmetros comuns às três buscas

Aceitos na query string (GET) ou no corpo JSON (POST). Quando enviados nos dois, a query string tem precedência.

| Parâmetro | Padrão | Descrição |
| --- | --- | --- |
| `query` | — | **Obrigatório.** O termo buscado: nome da variável, nome do path/app ou valor |
| `base_path` | `secret` | Onde a varredura começa. Aceita com ou sem `data/` e `metadata/` (`secret/data/users` = `secret/users`) |
| `match` | `contains` | `contains` (parcial, ignora maiúsculas/minúsculas), `exact` (igualdade literal) ou `regex` (RE2) |
| `max_results` | `500` | Limite de ocorrências retornadas; `truncated: true` indica que havia mais |
| `max_nodes` | `20000` | Limite de nós (pastas + segredos) percorridos, para conter varreduras muito grandes |
| `reveal` | `false` | `true` devolve o valor em claro no campo `value` em vez do `masked_value` |

Notas de comportamento:

- Funciona em mounts **KV v1 e KV v2**; a versão é detectada automaticamente e devolvida em `kv_version`.
- Cada ocorrência traz `path` (caminho lógico, como no `vault kv get`) e `api_path` (com `data/`, pronto para as demais rotas desta API).
- Ramos sem permissão de leitura são ignorados em silêncio: a busca devolve o que o token consegue ver, sem abortar.
- Valores não textuais (números, booleanos, objetos) são comparados em sua forma serializada.
- Os segredos são lidos em paralelo (8 leituras simultâneas) e a varredura para assim que `max_results` é atingido.

## Exemplo de Uso com cURL

### Listar ocorrências de uma senha sem alterar:
```bash
curl -X POST http://localhost:8080/updatePassword \
  -H "Content-Type: application/json" \
  -d '{
    "base_path": "secret/minha-app",
    "old_password": "senha-antiga",
    "mode": "list"
  }'
```

### Buscar e substituir senhas:
```bash
curl -X POST http://localhost:8080/updatePassword \
  -H "Content-Type: application/json" \
  -d '{
    "base_path": "secret/minha-app",
    "old_password": "senha-antiga",
    "new_password": "nova-senha-segura",
    "mode": "edit"
  }'
```

### Descobrir onde uma variável está:
```bash
curl "http://localhost:8080/searchKey?query=POSTGRES_PASSWORD&base_path=secret/general/dba"
```

### Listar os paths de uma aplicação:
```bash
curl "http://localhost:8080/searchPath?query=meu-app"
```

### Descobrir onde uma senha está reaproveitada:
```bash
curl "http://localhost:8080/searchValue?query=senha-antiga&match=exact"
```

## Considerações de Segurança

- **HTTPS**: Configure TLS/HTTPS para proteger as comunicações entre o cliente e a API
- **Gestão de Tokens**: Use variáveis de ambiente para armazenar credenciais do Vault
- **Políticas de Acesso**: Configure políticas adequadas no Vault para limitar o acesso
- **Logs**: Implemente logs detalhados para auditoria de operações sensíveis
- **Modo List**: Use o modo "list" para verificação antes de fazer alterações em produção
- **Valores Mascarados**: As rotas de busca devolvem os valores mascarados por padrão; `reveal=true` expõe o segredo em claro e deve ser usado com critério
- **Permissões do Token**: A busca só alcança os paths que o token do Vault pode listar e ler

## Estrutura do Projeto

```
.
├── cmd
│   └── server
│       └── main.go                # Ponto de entrada da aplicação
├── config
│   └── config.go                 # Carregamento de configurações
├── internal
│   ├── converter
│   │   └── converter.go          # Conversão de formatos YAML
│   ├── handler
│   │   ├── handler.go            # Handlers da API
│   │   ├── direct_updater_handler.go # Handler de atualização de senhas
│   │   └── search_handler.go     # Handlers das rotas de busca
│   ├── k8ssecret
│   │   └── k8ssecret.go          # Decodificação de segredos K8s
│   └── vault
│       ├── vault.go              # Operações básicas do Vault
│       ├── direct_updater.go     # Busca e substituição de senhas
│       ├── search.go             # Busca por variável, path e valor
│       └── search_test.go        # Testes da busca
├── .gitignore
├── Dockerfile
├── env_template                  # Template para variáveis de ambiente
├── go.mod
├── go.sum
└── README.md
```

## Testes

```bash
# testes de unidade (não precisam de Vault)
go test ./...

# inclui o teste de integração contra um Vault acessível
VAULT_TEST_ADDRESS=http://127.0.0.1:8200 \
VAULT_TEST_TOKEN=<token> \
VAULT_TEST_BASE_PATH=secret \
go test -race ./internal/vault
```

## Licença

Este projeto está licenciado sob a [Licença MIT](LICENSE).