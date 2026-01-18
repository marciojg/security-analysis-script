Script para extrair dependencias de `Gemfile.lock` e `Dockerfile` a partir de uma lista de repositorios com branch ou sha, gerando um CSV consolidado.

## Requisitos
- `bash`
- `git`
- `jq`
- `python3` (para analise de riscos com OSV)

Observacao: o script faz fetch shallow (`git fetch --depth 1`) do ref informado.

## Formato de entrada
Arquivo JSON com uma lista de objetos. Cada objeto deve ter `name` e `ref` (ou `sha`/`branch`).

Exemplo:
```json
[
  {"name":"git@github.com:org/app1.git","ref":"main"},
  {"name":"git@github.com:org/app2.git","sha":"a1b2c3d4"}
]
```

## Uso
```bash
chmod +x extract_deps.sh
./extract_deps.sh repos.json
```

Para escolher o diretorio de saida:
```bash
./extract_deps.sh repos.json ./out
```

## Saida
O script gera um CSV com nome `deps_YYYYmmdd_HHMMSS.csv` no diretorio informado (ou `.`). As colunas sao:
- `nome_repo`
- `ref`
- `arquivo` (Dockerfile ou Gemfile.lock)
- `nome_dependencia`
- `versao_dependencia`

## Analise de riscos (OSV)
Para priorizar dependencias por risco de vulnerabilidade, use o script `analyze_risks.py`.
Ele consulta o OSV (Open Source Vulnerabilities) e classifica a severidade em
`critical`, `high`, `medium`, `low` ou `none`, com base no CVSS.

Mapa de severidade (CVSS base score):
- critical: >= 9.0
- high: >= 7.0
- medium: >= 4.0
- low: > 0.0
- none: 0.0

Exemplo:
```bash
python3 analyze_risks.py out/deps_20260118_132350.csv --summary
```

Para Dockerfile, informe o ecosystem do sistema:
```bash
python3 analyze_risks.py out/deps_20260118_132350.csv --docker-ecosystem Debian
```

Para sobrescrever o mapeamento por arquivo:
```bash
python3 analyze_risks.py out/deps_20260118_132350.csv --ecosystem-map ecosystems.json
```

Exemplo de `ecosystems.json`:
```json
{
  "Gemfile.lock": "RubyGems",
  "Dockerfile": "Debian"
}
```

Notas:
- O script precisa de acesso a rede para chamar o OSV.
- Versoes `undefined` ou ecosystem desconhecido ficam com `analysis_status` apropriado.

## Exemplo pratico
1. Crie o arquivo `repos.json`:
```json
[
  {"name":"git@github.com:minha-org/minha-app.git","branch":"main"},
  {"name":"git@github.com:minha-org/minha-api.git","sha":"f00b4r1"}
]
```

2. Execute o script:
```bash
./extract_deps.sh repos.json
```

3. Resultado esperado (exemplo de linhas do CSV):
```csv
nome_repo,ref,arquivo,nome_dependencia,versao_dependencia
"git@github.com:minha-org/minha-app.git","main","Gemfile.lock","rails","7.0.8"
"git@github.com:minha-org/minha-app.git","main","Dockerfile","ruby","3.2.2"
"git@github.com:minha-org/minha-api.git","f00b4r1","Dockerfile","curl","undefined"
```

## Notas sobre o Dockerfile
- O script extrai dependencias de `FROM` e de installs comuns em `RUN`.
- Quando a versao nao estiver explicita, a versao sera `undefined`.
