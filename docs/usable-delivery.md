# Entrega utilizável — Cargo, npm, Pub e OCI

O schema de cada versão é definido pelas [migrations do binário](../internal/migrations/sql). Ao atualizar, use `registry migrate` do mesmo binário que executará `serve`.

Esta é a primeira entrega pensada para uso experimental de ponta a ponta. Ela **não é a v1** descrita em [development-plan.md](development-plan.md): o escopo foi reduzido por decisão do proprietário para quatro formatos, storage em objeto e login opcional via Muira. O que continua faltando para a v1 está em [O que esta entrega não cobre](#o-que-esta-entrega-não-cobre) e no [roadmap](roadmap.md).

Tudo aqui é opt-in e experimental. Há backup completo cifrado com verificação e restauração, e replicação contínua do SQLite; leia os limites antes de guardar dados que você não possa perder.

## O que está disponível

| Recurso | Como habilitar | Cliente real comprovado | Decisão |
| --- | --- | --- | --- |
| Cargo (sparse) | `REGISTRY_EXPERIMENTAL_CARGO=true` | Cargo 1.99.0: publish de dois crates (um com dependência privada) e build de um consumidor, usando o provider `registryctl` | [ADR 0031](adr/0031-cargo-publication-boundary.md) |
| npm | `REGISTRY_EXPERIMENTAL_NPM=true` | npm: publish e install de pacote scoped | [ADR 0039](adr/0039-npm-publication-boundary.md) |
| Pub (Dart) | `REGISTRY_EXPERIMENTAL_PUB=true` | Dart: publish e `pub get` | [ADR 0042](adr/0042-pub-catalog-boundary.md) |
| OCI | `REGISTRY_EXPERIMENTAL_OCI=true` | ORAS: push, pull, tags e retag. Docker rootless: login, push e pull de imagem de uma camada | [ADR 0044](adr/0044-own-oci-adapter.md) |
| Storage S3 compatível | `REGISTRY_STORAGE_DRIVER=s3` | npm pelo `serve` com bucket Floci. **R2/B2/S3 reais não comprovados** | [ADR 0019](adr/0019-s3-content-driver.md) |
| DR do banco | `REGISTRY_REPLICATION_ENABLED=true` | Ensaio de desastre pelos comandos reais, bucket Floci. **Provedor real não comprovado** | [ADR 0045](adr/0045-sqlite-replication-disaster-recovery.md) |
| Login Muira | `REGISTRY_MUIRA_ENABLED=true` | Provedor OIDC sintético. **Muira real não comprovado** | [ADR 0043](adr/0043-muira-identity-boundary.md) |

Arquivos genéricos e módulos Go continuam disponíveis. O [adapter Hex](hex.md) é opt-in (`REGISTRY_HEX_ENABLED=true`): a API recebe o tarball de `mix hex.build` e, após revisão, Mix e Rebar3 podem consumir as dependências pelo índice assinado.

Todas as jornadas com cliente real passam pelo comando `serve` de verdade, atrás de um front TLS local, e preparam usuário, grants e tokens direto no banco/serviço: elas provam o protocolo, não a jornada administrativa pela API.

## Interface web

Na aba **Revisões** de um repositório Cargo, npm ou Pub, o revisor pode baixar o arquivo submetido e aprovar ou rejeitar a publicação. O revisor delegado também pode abrir a fila pelo ID, mesmo sem acesso à administração da política. Para OCI, a interface permite revisar manifests, configurar tags imutáveis e remover tags ou manifests.

Administradores podem consultar o uso e configurar quotas de workspace e de repositório genérico, alterar a visibilidade e reenfileirar tarefas com falha ou liberar tarefas retidas após restauração. No repositório genérico, é possível enviar um arquivo, publicar o artefato e gerar um link temporário de download.

Abra a origem canônica (`https://registry.example.com/`) no navegador. Dá para entrar com senha, passkey ou Muira; criar workspaces e repositórios; ver como configurar cada cliente; conceder acesso; emitir tokens; convidar pessoas; configurar CI com contas de serviço e trusted publishing; revisar imagens OCI; gerenciar TOTP e passkeys; e, para administradores, ligar o cadastro por convite, ver a replicação e gerar links de recuperação. O que não está na interface continua pela API. Ver [ADR 0052](adr/0052-web-interface.md).

## Subindo uma instância

O servidor fica atrás de um proxy que termina TLS. Prepare o launcher e a lista de destinos conforme a [política de saída no Linux](egress-sandbox.md). Use um namespace novo para cada invocação, inclusive nas operações de backup e manutenção descritas abaixo. A administração do dia a dia está na interface web; o restante é pela API HTTP.

```sh
export REGISTRY_DATA_DIR=/var/lib/registry
export REGISTRY_MASTER_KEY_FILE=/etc/registry/master.key      # fora do data dir
export REGISTRY_CANONICAL_ORIGIN=https://registry.example.com
export REGISTRY_ASSET_ORIGIN=https://assets.registry.example.com
# Configure REGISTRY_TRUSTED_PROXIES com o IP do proxy visto pelo registry.
export REGISTRY_EXPERIMENTAL_CARGO=true
export REGISTRY_EXPERIMENTAL_NPM=true
export REGISTRY_EXPERIMENTAL_PUB=true
export REGISTRY_EXPERIMENTAL_OCI=true

registry_offline init-master-key
registry_offline migrate            # sempre explícito; o serve nunca migra
registry_offline bootstrap-admin    # interativo, cria o primeiro administrador
# Suba serve com a publicação da porta pelo launcher descrito no guia de egress.
```

Migrations continuam em Goose, aplicadas só por `registry migrate`. A v41 reconstrói `registry_repositories` no SQLite para aceitar o formato `oci`; pare o servidor antes de migrar.

### Storage em objeto (R2, B2, S3)

```sh
export REGISTRY_STORAGE_DRIVER=s3
export REGISTRY_S3_ENDPOINT=https://<account>.r2.cloudflarestorage.com
export REGISTRY_S3_REGION=auto
export REGISTRY_S3_BUCKET=registry-packages
export REGISTRY_S3_PREFIX=prod                                 # opcional
export REGISTRY_S3_ACCESS_KEY_ID_FILE=/etc/registry/s3-access-key-id
export REGISTRY_S3_SECRET_ACCESS_KEY_FILE=/etc/registry/s3-secret-access-key
export REGISTRY_S3_ALLOWED_NETWORKS=<CIDRs do endpoint>
export REGISTRY_S3_DNS_SERVER=1.1.1.1:53                       # obrigatório para endpoint por nome
```

- Os arquivos de credencial precisam ser do usuário do processo, modo `0600`/`0400`, sem symlink. Nada é lido de variáveis `AWS_*`.
- A saída só alcança o endpoint configurado, nos CIDRs configurados. Você precisa informar as redes do provedor; sem elas o servidor não sobe.
- Todos os formatos passam a guardar os bytes no bucket. **Continuam em disco local:** o banco SQLite, `<data>/s3-staging` (cada leitura e escrita baixa/gera o objeto inteiro ali para verificar o SHA-256) e os stagings de upload dos formatos. Reserve disco para isso: o teto do staging S3 é `(2 × 1 GiB + 1) × REGISTRY_S3_MAX_CONCURRENT` (default 8).
- Para migrar uma instância que já tem dados em filesystem: pare **todas** as instâncias do `serve` que compartilham o banco ou o bucket, configure as variáveis acima e rode `registry migrate-objects` (verificado, repetível, não apaga a cópia local). Depois suba o `serve` e, quando estiver satisfeito, remova `<data>/object-store`. O lock de instância é local ao diretório de dados e não coordena com outras instâncias; ver [ADR 0047](adr/0047-offline-object-maintenance.md).
- Antes de confiar num provedor, valide nele: escrita condicional `If-None-Match: *` em `PutObject` (nenhum provedor foi verificado aqui; um que ignore a condição enfraquece a imutabilidade para quem tem escrita no bucket), objetos próximos de 1 GiB dentro do limite de 2 minutos por requisição, e comportamento sob falha.
- Em um **bucket de teste** já criado, `bash scripts/check-s3-conditions.sh HTTPS_ENDPOINT BUCKET REGIÃO` usa a AWS CLI para disputar uma chave aleatória, conferir os bytes vencedores e testar exclusão condicionada ao ETag. Restrinja a identidade da CLI ao prefixo `registry-qualification/`; em buckets versionados, inclua também `s3:DeleteObjectVersion` para remover as versões de teste. Em falha, a chave exibida pode permanecer para inspeção. Esse ensaio complementa a publicação e a restauração pelo próprio registry.

### Login via Muira (opcional)

Para usar Authentik com provisionamento contínuo de usuários e grupos, consulte o [guia de Authentik OIDC e SCIM](authentik-scim.md). Essa integração é configurada separadamente do Muira e vem desativada.

```sh
export REGISTRY_MUIRA_ENABLED=true
export REGISTRY_MUIRA_ISSUER=https://auth.example.com
export REGISTRY_MUIRA_CLIENT_ID=<client id>
export REGISTRY_MUIRA_CLIENT_SECRET_FILE=/etc/registry/muira-client-secret
export REGISTRY_MUIRA_ALLOWED_NETWORKS=<CIDRs do Muira>
export REGISTRY_MUIRA_DNS_SERVER=1.1.1.1:53
```

1. No console do Muira, registre um cliente com redirect URI exatamente `https://registry.example.com/api/v1/auth/muira/callback` e grave o segredo no arquivo acima.
2. O administrador local (criado no bootstrap) pode vincular a própria conta: `POST /api/v1/auth/muira/link` devolve a URL de autorização.
3. Para outras pessoas, o administrador pré-autoriza o `sub` do Muira (UUID do usuário, não o e-mail): `POST /api/v1/admin/muira/users` com `{"subject": "...", "display_name": "..."}`. A conta nasce sem senha local e **sem nenhum acesso**; membership e grants são atribuídos como para qualquer usuário.
4. Login: o navegador abre `GET /api/v1/auth/muira/start`.

O login local continua funcionando. O Muira substitui apenas a senha: quem administra a instância ou um workspace ainda precisa do TOTP local, e operações sensíveis continuam exigindo MFA local recente. Quem não foi vinculado nem pré-autorizado recebe 401 e nenhuma conta é criada.

Para contas locais, use convites (abaixo).

### Convidando pessoas

1. Uma vez, o administrador da instância permite cadastro por convite: `PUT /api/v1/admin/signup-policy` com `{"policy":"invitations"}`.
2. Um owner ou administrador do workspace cria o convite: `POST /api/v1/workspaces/{w}/invitations` com `{"role":"member"}`. O token aparece uma vez; entregue-o por um canal seu. Com e-mail configurado, inclua `"email"` e o convite vai direto para a pessoa (o token não é devolvido), e a conta criada por ele já nasce com esse e-mail confirmado.
3. A pessoa cria a conta com `POST /api/v1/auth/invitations/redeem` (`token`, `login_name`, `display_name`, `password`) e faz login. Quem já tem conta, inclusive pelo Muira, usa `POST /api/v1/invitations/accept` com `{"token":"..."}` estando logado.
4. Conceda os grants de repositório; o convite dá só a membership.

Detalhes no [ADR 0046](adr/0046-workspace-invitations.md).

### E-mail (opcional)

Sem `REGISTRY_EMAIL_PROVIDER`, nada é enviado e os links continuam sendo entregues à mão. Com ele, o registry envia convites, recuperação de senha, confirmação de e-mail e avisos de segurança (senha redefinida, TOTP cadastrado, passkey cadastrada ou removida, e-mail trocado).

| Provedor | Variáveis |
| --- | --- |
| `sabia` | `REGISTRY_EMAIL_API_ORIGIN` (origem HTTPS da instância), `REGISTRY_EMAIL_API_KEY_FILE` (chave `sb_live_…`). O remetente vem do perfil de canal do Sabiá. |
| `resend` | `REGISTRY_EMAIL_API_KEY_FILE`, `REGISTRY_EMAIL_FROM`; origem padrão `https://api.resend.com` |
| `millionsend` | `REGISTRY_EMAIL_API_KEY_FILE`, `REGISTRY_EMAIL_FROM`; origem padrão `https://api.millionsend.com` (ou a sua, se for self-hosted) |
| `smtp` | `REGISTRY_EMAIL_SMTP_ADDRESS` (`host:porta`), `REGISTRY_EMAIL_SMTP_SECURITY` (`starttls` padrão, `tls` ou `none` só para IP de loopback), `REGISTRY_EMAIL_SMTP_USERNAME` + `REGISTRY_EMAIL_SMTP_PASSWORD_FILE` opcionais, `REGISTRY_EMAIL_FROM` |

Todos exigem `REGISTRY_EMAIL_ALLOWED_NETWORKS` e aceitam `REGISTRY_EMAIL_DNS_SERVER` e `REGISTRY_EMAIL_CA_FILE`, como as outras integrações. As mensagens ficam numa fila no banco, cifrada com a chave mestra, e são repetidas em falhas temporárias com a mesma chave de idempotência.

- **Sabiá:** antes do primeiro envio, publique os templates com a chave de deploy: `POST {origem}/v1/template-deployments/plan` e depois `/apply` com o corpo de `sabia/templates.json` (no apply, acrescente `"confirmations": []`). Faça isso no deploy, como uma migration. O arquivo é gerado pelo código: `go test ./internal/email -run TestTemplatesAndSabiaManifest -update-sabia-manifest`.
- **Desenvolvimento com Mailpit:** `make setup-mailpit`, rode `/tmp/opencode/private-registry-mailpit/mailpit --smtp 127.0.0.1:1025 --listen 127.0.0.1:8025` e use `REGISTRY_EMAIL_PROVIDER=smtp`, `REGISTRY_EMAIL_SMTP_ADDRESS=127.0.0.1:1025`, `REGISTRY_EMAIL_SMTP_SECURITY=none`, `REGISTRY_EMAIL_ALLOWED_NETWORKS=127.0.0.1/32`. As mensagens aparecem em `http://127.0.0.1:8025`.

**Acompanhamento:** `GET /api/v1/admin/email` (administrador) devolve `health`: `ok`, `failing` (há e-mail abandonado) ou `stalled` (mensagem parada há mais de 30 min). Use esse campo no seu monitor. A interface marca o menu Administração enquanto houver problema, e o painel de e-mail lista as falhas com o motivo e o botão **Reenviar**. Corrija a causa antes de reenviar (template não publicado, remetente não verificado, chave errada).

Cada pessoa confirma o próprio e-mail em **Conta** na interface (ou `PUT /api/v1/account/email`). Só um e-mail confirmado recebe links de recuperação e avisos. Detalhes no [ADR 0054](adr/0054-transactional-email.md).

### Liberando espaço

A coleta OCI e as expirações só removem referências. Para apagar de fato os objetos que nada referencia, numa janela de manutenção com **todas** as instâncias do `serve` paradas (o lock de instância é local ao diretório de dados e não coordena com outras instâncias que compartilhem o banco ou o bucket): `registry collect-objects` (só relata) e depois `registry collect-objects --apply`. Objetos com menos de 24 h e qualquer objeto ainda referenciado são mantidos.

No PostgreSQL, uma interrupção pode deixar uma reserva ativa e impedir `serve` e novas coletas destrutivas. Use o `run_id` e siga a [retomada da manutenção](adr/0047-offline-object-maintenance.md#retomada-no-postgresql) antes de liberar a reserva.

### Backups

```sh
export REGISTRY_BACKUP_S3_ENDPOINT=https://<outro provedor ou conta>
export REGISTRY_BACKUP_S3_REGION=auto
export REGISTRY_BACKUP_S3_BUCKET=registry-backups
export REGISTRY_BACKUP_S3_ACCESS_KEY_ID_FILE=/etc/registry/backup-access-key-id
export REGISTRY_BACKUP_S3_SECRET_ACCESS_KEY_FILE=/etc/registry/backup-secret-access-key
export REGISTRY_BACKUP_S3_ALLOWED_NETWORKS=<CIDRs do endpoint>
export REGISTRY_BACKUP_S3_DNS_SERVER=1.1.1.1:53
export REGISTRY_BACKUP_AGE_RECIPIENT=age1pq1...   # chave pública pós-quântica; a identidade fica fora do servidor
```

- Gere a chave com `age-keygen -pq -o identity.txt` num lugar seguro; só a linha `age1pq1...` (≈2 KB) vai para o servidor. A identidade `AGE-SECRET-KEY-PQ-1...` abre os backups cifrados para essa chave, e só para ela. O servidor valida o destinatário ao carregar a configuração: defina a chave antes de subir o `serve` ou de agendar o `backup`.
- Agende `registry backup` (por exemplo diário, por systemd timer). Ele roda com o servidor no ar, funciona com SQLite e PostgreSQL (com `pg_dump` do mesmo major) e mantém a cópia recém-publicada mais as outras mais recentes até o limite (`REGISTRY_BACKUP_RETAIN`, padrão 7).
- Agende também `registry verify-backup --identity identity.txt`, de preferência em outro host: ele decifra e confere banco e todos os objetos.
- Para reconstruir em outro host, siga o ensaio abaixo antes de liberar tráfego.
- Trocar o destinatário exige um bucket novo ou recifrar os objetos existentes: o bucket reaproveita objetos pelo hash, e os que já estão lá continuam cifrados para a chave que os publicou. Enquanto houver snapshots da chave anterior na retenção, guarde a identidade anterior; a nova não abre esses snapshots.
- Use um bucket e, de preferência, um provedor diferentes dos de produção. Detalhes no [ADR 0048](adr/0048-encrypted-installation-backups.md).

#### Ensaio de perda do servidor

Execute os comandos `registry …` abaixo pelo [launcher com política de saída](egress-sandbox.md), no host de origem e no de destino. O `--identity` aponta para um arquivo visível no namespace (por exemplo, em `/keys` quando usar o launcher), e a política precisa incluir o bucket de backup e, quando usados, o PostgreSQL e o storage de destino.

1. Antes do ensaio, publique um pacote de teste e registre sua versão, digest e horário. Guarde fora do host a configuração, a chave mestra, os arquivos de credenciais necessários e a identidade privada `age`. O bucket de backup precisa continuar acessível sem o host original.
2. Rode `registry backup`. Registre o ID concluído e o horário do snapshot. Do host de recuperação, rode `registry verify-backup --identity /keys/identity.txt --id ID`, substituindo `ID` pelo identificador registrado. Um código de saída diferente de zero interrompe o ensaio.
3. Prepare uma instalação isolada com o **mesmo binário** e cópias da configuração e chave. Use diretório de dados vazio, storage de destino separado e, no PostgreSQL, banco vazio com `pg_restore` do mesmo major. Não aponte para o banco ou bucket de conteúdo ativo. Mantenha a origem canônica acessível apenas para os clientes do ensaio; não mude o DNS público.
4. Anote o início da recuperação e rode `registry restore-backup --identity /keys/identity.txt --id ID`. Inicie `registry serve` atrás do proxy TLS isolado. Verifique `/readyz`, entre com a conta de teste e segundo fator e instale o pacote num cliente com cache vazio. Compare o digest ao registrado antes do backup.
5. Antes de reabrir tráfego, reaplique revogações ocorridas depois do snapshot (contas, sessões, grants e tokens). Verifique que uma credencial revogada não consegue baixar o pacote privado. Se não houver registro confiável das revogações, mantenha o acesso fechado até invalidar ou substituir as credenciais afetadas.
6. Registre o tempo do início da restauração até o download íntegro (tempo de recuperação) e a diferença entre o instante da perda simulada e o último snapshot recuperável (janela de perda). Repita com cada banco usado na instalação. O sucesso do ensaio SQLite não mede a recuperação do PostgreSQL.

O agendador deve tratar saída não zero de `backup` e `verify-backup` como falha. Monitore também a **idade da última verificação bem-sucedida**: só observar erros não detecta um timer que parou de executar.

Para repetir o ensaio automatizado local, rode `go test -tags=integration -count=1 -timeout=15m -run '^TestTotalLossRecoveryDrill$' -v ./cmd/registry`. Ele usa Floci, PostgreSQL descartável, chaves sintéticas e npm. Em uma execução no checkout de desenvolvimento, da remoção da origem até o login TOTP e instalação npm foram **529 ms em SQLite e 4,897 s em PostgreSQL**. Um pacote pequeno no mesmo host não mede o tempo de recuperação do seu acervo.

### Disaster recovery do banco (SQLite)

```sh
export REGISTRY_REPLICATION_ENABLED=true
export REGISTRY_REPLICATION_S3_ENDPOINT=https://<account>.r2.cloudflarestorage.com
export REGISTRY_REPLICATION_S3_REGION=auto
export REGISTRY_REPLICATION_S3_BUCKET=registry-dr
export REGISTRY_REPLICATION_S3_ACCESS_KEY_ID_FILE=/etc/registry/dr-access-key-id
export REGISTRY_REPLICATION_S3_SECRET_ACCESS_KEY_FILE=/etc/registry/dr-secret-access-key
export REGISTRY_REPLICATION_S3_ALLOWED_NETWORKS=<CIDRs do endpoint>
export REGISTRY_REPLICATION_S3_DNS_SERVER=1.1.1.1:53
```

O `serve` passa a enviar o banco para o bucket a cada 30 s quando há mudanças (`REGISTRY_REPLICATION_INTERVAL_SECONDS`), e mais uma vez ao encerrar. Use credenciais e, de preferência, bucket diferentes dos do object store. Só Linux amd64 e só SQLite. Detalhes e limites no [ADR 0045](adr/0045-sqlite-replication-disaster-recovery.md).

Para reconstruir um host perdido:

1. Restaure a chave mestra e os arquivos de credenciais a partir da **sua** cópia (o registry não os replica) e reconfigure as mesmas variáveis.
2. Com o diretório de dados vazio, rode `registry restore-database`. Ele nunca sobrescreve um banco existente.
3. Rode `registry serve`. Os pacotes voltam a ser servidos se o storage for S3; com storage em filesystem os bytes se perderam com o host.

Perde-se o que foi escrito depois do último envio, e o que foi revogado depois desse ponto precisa ser revogado de novo. Acompanhe `GET /api/v1/admin/replication` (campo `health` diferente de `current` pede atenção) ou os logs: cada ciclo que falha gera `WARN`, e a partir da terceira falha seguida, `ERROR`.

### Passkeys

Com uma sessão (e MFA recente, se a conta já tiver segundo fator), `POST /api/v1/auth/passkeys/registration/start` com `{"name":"..."}` devolve as opções para `navigator.credentials.create`; o resultado vai para `.../registration/finish`. Para entrar sem senha: `.../login/start` e `.../login/finish` com o resultado de `navigator.credentials.get`. A verificação do usuário (PIN/biometria) é obrigatória e a sessão já sai com MFA. Detalhes no [ADR 0051](adr/0051-passkeys.md).

As opções chegam em JSON, não no formato binário que a API WebAuthn exige: `challenge`, `user.id` e os `id` de `allowCredentials`/`excludeCredentials` são base64url e precisam virar `ArrayBuffer` antes da chamada (`PublicKeyCredential.parseCreationOptionsFromJSON`/`parseRequestOptionsFromJSON` fazem isso onde existirem; a interface web decodifica os campos à mão). A resposta do navegador também precisa ser serializada em JSON com `id`, `rawId`, `type` e os campos de `response` em base64url antes do `finish`, como faz `credentialJSON` em `internal/webui/static/app.js`.

### Quando alguém perde o acesso

- Primeiro, os códigos de recuperação de MFA.
- Sem eles, ou se esqueceu a senha: um administrador da instância gera um link em `POST /api/v1/admin/users/{id}/recovery` (com `"reset_mfa": true` para remover TOTP e passkeys) e entrega à pessoa, que define a nova senha em `POST /api/v1/auth/recovery` e entra de novo.
- Com e-mail configurado e e-mail confirmado: "Esqueci minha senha" na tela de login (`POST /api/v1/auth/recovery/request` com o login). O link chega por e-mail, vale 1 h e só troca a senha: o segundo fator continua sendo pedido. O administrador também pode mandar o link por e-mail com `"send_email": true`, sem vê-lo.
- Se nenhum administrador consegue entrar: `registry recover-admin` no servidor, em terminal interativo.

Detalhes no [ADR 0050](adr/0050-account-recovery.md).

### Publicação por CI

Os exemplos publicam o pacote npm na raiz do projeto quando uma tag `v*` é enviada. Use um repositório npm no registry com `REGISTRY_EXPERIMENTAL_NPM=true` e sem revisão obrigatória para publicação direta. Em um repositório com revisão, o upload fica pendente e o `npm publish` não reporta sucesso antes da aprovação.

**Preparação no registry.** Use uma conta de serviço por pipeline. Nas rotas abaixo, `w` e `r` são os UUIDs do workspace e do repositório **no registry**, e `u` é o `user_id` da conta de serviço. Faça as alterações com sessão de owner/administrador do workspace, CSRF e MFA recente.

1. `POST /api/v1/workspaces/{w}/service-accounts` com `{"description":"Publicação npm por CI"}`. Use o `user_id` retornado.
2. `PUT /api/v1/workspaces/{w}/repositories/{r}/grants/{u}/publisher` e `PUT /api/v1/workspaces/{w}/repositories/{r}/npm/tag-managers/{u}`, sem corpo. `npm publish` também define uma dist-tag (por padrão, `latest`), daí o segundo grant. Para só publicar, não conceda `reader`.

**Configuração comum no forge.** Defina `REGISTRY_ORIGIN` (origem canônica HTTPS, sem caminho ou barra final), `REGISTRY_WORKSPACE_ID` e `REGISTRY_REPOSITORY_ID` como variáveis do repositório. Copie [o script de publicação](../examples/ci/private-registry-publish.mjs) para `.ci/private-registry-publish.mjs` no projeto. O checkout e a publicação usam apenas ferramentas do runner: Bash, Git, `base64` (GNU), Node.js 22+ e npm. O pacote precisa estar pronto para publicar: o script não instala dependências, não executa build, nem roda scripts de ciclo de vida do npm. Restrinja quem pode criar as tags de release e alterar o workflow, o script ou o pacote que elas apontam.

- **GitHub Actions — OIDC.** Copie [o workflow](../examples/ci/github-npm-oidc.yml) para `.github/workflows/registry-npm.yml` no projeto. Habilite `REGISTRY_TRUSTED_PUBLISHING_GITHUB=true` no registry e configure `REGISTRY_TRUSTED_PUBLISHING_GITHUB_ALLOWED_NETWORKS` e `REGISTRY_TRUSTED_PUBLISHING_GITHUB_DNS_SERVER` para a descoberta e o JWKS de `token.actions.githubusercontent.com`. Crie o environment `registry-release` no GitHub e limite-o às tags de release. Registre `POST /api/v1/workspaces/{w}/repositories/{r}/trusted-publishers` com `{"service_account_id":"<u>","repository":"<dono>/<projeto-no-github>","ref":"refs/tags/v*","environment":"registry-release"}`. Mantenha o filtro de tags e o nome do environment alinhados entre a regra do registry e o workflow. Com `id-token: write`, o script pede um JWT com audiência igual à origem do registry, troca-o via `POST /api/v1/trusted-publishing/github/exchange` e usa `write.bearer` por até 15 minutos. O registry vincula o ID numérico do repositório no GitHub no primeiro uso. Nenhum segredo do registry precisa ser cadastrado no GitHub. A emissão pelo GitHub real não foi testada.
- **Gitea Actions — token restrito.** Copie [o workflow](../examples/ci/gitea-npm-token.yml) para `.gitea/workflows/registry-npm.yml` no projeto. Habilite Actions no repositório e disponibilize um runner Linux confiável com o label `registry-publisher` (por exemplo, `registry-publisher:host` no `act_runner` instalado em um host dedicado), com as ferramentas acima e acesso HTTPS ao Gitea e ao registry. Emita `POST /api/v1/workspaces/{w}/service-accounts/{u}/tokens` com `{"repository_id":"<r>","kind":"npm-write","ttl_seconds":604800}` (exemplo: 7 dias; máximo de 30 dias). Salve o `bearer` exibido na emissão no secret **do repositório** `REGISTRY_NPM_WRITE_TOKEN`. O `github.token` do job é usado apenas para buscar o código no Gitea. Para rotacionar, emita o substituto, atualize o secret e revogue o antigo com `DELETE /api/v1/workspaces/{w}/service-accounts/{u}/tokens/npm-write/{token_id}`. Revogar `publisher` ou desativar a conta também impede a publicação.

O script mantém as credenciais em memória durante a troca e passa o token npm pelo ambiente somente para o cliente. O npm usa uma configuração temporária com referência à variável, limitada ao host e ao caminho do repositório. Não habilite rastreamento de shell nos passos de checkout ou publicação.

**Validação local:** `GOMAXPROCS=2 go test -p=1 -tags=integration ./internal/server -run '^TestCINPMExamples$' -count=1`. O teste executa os passos de publicação dos dois YAMLs com npm, registry HTTPS/SQLite e credenciais sintéticas. Também cobre a recusa de reuso do JWT e de publicação com token estático em outro repositório. O teste não executa os passos de checkout nem dispara os workflows nos forges.

Para exercitar também o disparo e o checkout no Gitea, rode `bash scripts/test-gitea-npm-local.sh /caminho/gitea /caminho/act_runner /caminho/node-prefix`. Com Gitea 1.27.3 e act_runner 0.2.13, o push da branch não disparou o job; a tag `v1.0.0` publicou uma versão (HTTP 201). A tag `v1.0.1` tentou publicar em outro repositório com o mesmo token e recebeu HTTP 401, sem gravar a versão.

Detalhes no [ADR 0049](adr/0049-service-accounts-and-trusted-publishing.md).

## Usando cada formato

Em todos os casos: crie o repositório com o formato certo (`POST /api/v1/workspaces/{workspace}/repositories` com `"format": "cargo" | "npm" | "pub" | "oci"`, só aceito com o adapter habilitado), conceda `reader`/`publisher` explicitamente (membership não dá acesso) e emita os tokens. Leitura usa o **token pessoal de leitura** (`…/personal-read-tokens`); publicação usa o **token de escrita do formato** (`…/cargo-write-tokens`, `…/npm-write-tokens`, `…/pub-write-tokens`, `…/oci-write-tokens`). Tokens são por repositório, expiram em até 30 dias e aparecem uma única vez.

### Cargo

O Cargo precisa de tokens diferentes para ler o índice e para publicar. O `registryctl` faz esse papel como credential provider:

```toml
# ~/.cargo/config.toml
[credential-alias]
private-registry = ["registryctl", "-index", "sparse+https://registry.example.com/cargo/<workspace>/<repository>/index/",
                    "-read-token-file", "/home/me/.config/registry/cargo-read",
                    "-write-token-file", "/home/me/.config/registry/cargo-write"]

[registries.private]
index = "sparse+https://registry.example.com/cargo/<workspace>/<repository>/index/"
credential-provider = "private-registry"
```

Os arquivos de token precisam ser `0600`. O provider só entrega token para o índice configurado e nunca permite cache pelo Cargo.

Para guardar os tokens no cofre do sistema em vez de arquivos, troque as duas opções `-…-token-file` por `-keychain` e faça um login para cada token. O prefixo do token define o uso:

```bash
read -rs TOKEN && printf '%s\n' "$TOKEN" | cargo login --registry private; unset TOKEN
```

O token precisa vir pela entrada padrão, como acima. `cargo logout --registry private` apaga as entradas locais, mas não revoga os tokens. Testado só com GNOME Keyring; detalhes e limites no [ADR 0055](adr/0055-cargo-token-keychain.md).

### npm

```ini
# .npmrc
@escopo:registry=https://registry.example.com/npm/<workspace>/<repository>/
//registry.example.com/npm/<workspace>/<repository>/:_authToken=<token>
```

Use o token de escrita para `npm publish` e o de leitura para `npm install`.

### Pub

```sh
dart pub token add https://registry.example.com/pub/<workspace>/<repository>
```

e `publish_to` / `hosted` apontando para a mesma URL.

### OCI

```sh
oras login registry.example.com -u token --password-stdin <<< "$OCI_WRITE_TOKEN"
oras push registry.example.com/<workspace>/<repository>/time/app:v1 ./arquivo
```

O usuário é ignorado; a senha é o token. Para pull, use o token pessoal de leitura.

Owners e administradores do workspace gerenciam o repositório pela API (CSRF e MFA recente): `PUT .../oci-policy` liga tags imutáveis, `DELETE .../oci-tags/{tag}?image=<nome>` remove uma tag e `DELETE .../oci-manifests/{digest}` remove um manifest e suas tags. A quota lógica do repositório e do workspace também vale para OCI. Blobs sem manifest são liberados depois de 24 h. Com `PUT .../oci-review-policy` ligado, manifests novos esperam aprovação de outro manager em `.../oci-reviews` antes de serem publicados. `docker login` aceita qualquer senha (o `/v2/` não tem como validar token por repositório); o erro aparece no primeiro push/pull.

## O que esta entrega não cobre

Itens obrigatórios da v1 que **não** estão feitos e afetam o uso:

- **Backup:** não inclui chave mestra, segredos nem configuração; agendamento, alerta e o host do verificador são do operador. As peças internas antigas de recovery isolado (`RECOVERY_INCOMPLETE`) continuam existindo, mas o caminho de operador é `backup`/`restore-backup`.
- **OCI:** o ORAS confirmou mount entre repositórios do mesmo workspace e descoberta de referrers publicados. O Docker rootless fez push e pull de uma imagem de uma camada. Um containerd independente verificou o manifest e a configuração via `ctr content fetch`, sem desempacotar ou executar a imagem. A remoção física continua offline; cada blob é limitado a 1 GiB.
- **Storage S3:** sem qualificação em provedor real e sem multipart; migração e coleta de órfãos só offline.
- **Muira:** login real não validado; sem logout federado. Ao concluir o login pelo navegador, o callback retorna à interface web; clientes que solicitam JSON recebem a resposta da API.
- **Interface web parcial** (as tarefas comuns); **sem SCIM contínuo;** e-mail testado com Mailpit e servidores falsos, nenhum envio real por Sabiá, Resend ou MillionSend; trusted publishing só para GitHub Actions. Passkeys testadas no Chromium com autenticador virtual, não em Safari, Firefox ou chave física.
- **Hex:** publicação pela API do registry; `mix hex.publish` e distribuição de documentação não estão disponíveis. Veja os [clientes e limites exercitados](hex.md).
- Uma instância ativa; nada aqui foi testado com várias.
- **arm64:** validado só por emulação QEMU ([ADR 0053](adr/0053-arm64-validation.md)); a replicação do SQLite não roda em arm64, use os backups.

## Evidência desta entrega

- `cmd/registry`: jornadas pelo `serve` real com Cargo, npm, Dart e ORAS; npm com storage S3 (Floci); opt-in e recusa de Muira inalcançável; recuperação de senha por e-mail via SMTP no Mailpit; jornada no Chromium incluindo confirmação de e-mail e "esqueci minha senha".
- `internal/server`: jornadas HTTP de OCI e de Muira contra provedor sintético.
- `internal/oci`: mesma bateria em SQLite e PostgreSQL real.
- `internal/config`, `internal/secrets`, `internal/storage`, `cmd/registryctl`: configuração, arquivos de segredo, composição S3 e provider do Cargo.

Cada fatia passou três repetições com race nos testes focados.

Gate integral em 11/11/2026, sobre o commit `cbb8462`: build sem CGO, `format-check`, `go vet` (normal e integração), sintaxe dos scripts, unitários, integração com `-count=3` e integração com `-race -count=1` em todo o repositório, com `-timeout=40m` por pacote (o `Makefile` usa 20m) e cache Go dedicado. Na primeira execução o spike `internal/spikes/npmregistry` falhou por ambiente (o `PATH` tinha Node 26.13.0 e o spike exige 24.21.0), o que interrompeu a cadeia antes do estágio race; com Node 24.21.0 no `PATH`, esse pacote e `cmd/registry` passaram em três repetições e o estágio race passou inteiro. Não foi um único `make verify` contínuo. A jornada Docker ficou pulada (opt-in).
