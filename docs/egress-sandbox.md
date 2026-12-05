# Política de saída do registry no Linux

Cada comando do binário `registry` instala uma política de saída no kernel antes de carregar a configuração da aplicação, abrir o banco ou despachar o comando. Depois da instalação pelo `nft`, o processo perde suas capacidades Linux e a política vale também para cada descendente, inclusive `pg_dump` e `pg_restore`. `registryctl` é um cliente separado.

Por padrão, novas conexões TCP e datagramas UDP de saída são bloqueados, inclusive para loopback. A política permite apenas os destinos explícitos e as respostas TCP a conexões recebidas. O bind do `serve` continua configurado por `REGISTRY_LISTEN_ADDRESS`; exponha a porta pelo proxy TLS como antes. ARP e descoberta IPv6 de vizinhos continuam disponíveis para a rede local.

## Pré-requisitos

- Linux amd64 ou arm64, namespaces de usuário e de rede não privilegiados, `nft` (nftables `inet` e conntrack), seccomp com sincronização de threads e Bubblewrap (`bwrap`). Use uma conta de serviço sem privilégios e um `PATH` confiável com as ferramentas do sistema.
- Use um **namespace de rede novo e dedicado** a cada invocação de `registry`, pertencente ao namespace de usuário do processo. O binário recusa a rede do host e aborta se a instalação da política ou a remoção de privilégios falhar. Não compartilhe o namespace com helpers privilegiados, não use rede do host nem entregue sockets por herança.
- Compile no checkout com a toolchain do `go.mod`, sem cgo. Execute o binário recém-compilado por caminho absoluto ou instale-o no diretório de binários da conta:

  ```sh
  CGO_ENABLED=0 go build -o "$HOME/.local/bin/registry" ./cmd/registry
  ```

## Inicialização offline: SQLite e objetos em disco

A partir do checkout, com `unshare` (util-linux) e `ip` (iproute2), rode em um shell POSIX:

```sh
umask 077
install -d -m 700 "$HOME/registry-data" "$HOME/registry-keys"
sandbox="$PWD/scripts/registry-sandbox.sh"
binary="$HOME/.local/bin/registry"
data="$HOME/registry-data"
keys="$HOME/registry-keys"
unset REGISTRY_EGRESS_ALLOWLIST

registry_offline() {
    unshare --user --map-root-user --net -- /bin/sh -ec \
        'ip link set lo up; exec "$@"' sh /bin/sh "$sandbox" "$binary" "$data" "$keys" "$@"
}

registry_offline init-master-key
registry_offline migrate
registry_offline bootstrap-admin
```

Isso inicializa uma instalação nova sem rede. Configure as origens canônica e de assets e o proxy TLS antes de `serve`. Se o banco for PostgreSQL, configure a rede e a lista de destinos **antes** de `migrate` e `bootstrap-admin` e execute-os pelo launcher conectado.

O launcher cria uma raiz de montagem privada, com os diretórios da instalação em `/data` e `/keys`, a chave mestra em `/keys/master.key` e as ferramentas do sistema em leitura. A raiz privada permite manter a validação de ownership da chave em uma instalação rootless; UID 0 do host não é mapeado nesse namespace. Use os **caminhos internos** nas configurações de arquivos de credencial, certificados, backups e banco. O script supõe a estrutura Linux convencional com `/usr`, `/bin` e `/lib`. Coloque `pg_dump` e `pg_restore` no PATH interno se usar backup PostgreSQL.

## Execução conectada: RootlessKit

O exemplo IPv4 usa RootlessKit e `slirp4netns`, instalados previamente, com o suporte de mapeamento subordinado de UID/GID requerido pelo RootlessKit. A rede virtual é criada no escopo do serviço; não é necessário instalar regras de firewall na rede do host. Rode o launcher em primeiro plano sob o supervisor. O exemplo publica a porta só no loopback do host:

```sh
export REGISTRY_LISTEN_ADDRESS=0.0.0.0:8080

registry_connected() {
    rootlesskit --net=slirp4netns --disable-host-loopback --copy-up=/etc \
        -- /bin/sh "$sandbox" "$binary" "$data" "$keys" "$@"
}

# Use registry_connected para init-master-key, migrate, bootstrap-admin,
# backup, verify-backup, restore-backup e demais comandos conforme a operação.
rootlesskit --net=slirp4netns --disable-host-loopback --copy-up=/etc \
    --port-driver=slirp4netns -p 127.0.0.1:18080:8080/tcp \
    -- /bin/sh "$sandbox" "$binary" "$data" "$keys" serve
```

Aponte o proxy TLS para `127.0.0.1:18080`. Use o encaminhamento do `slirp4netns`, que entrega conexões pela interface virtual. Um encaminhador que abra uma **nova conexão de dentro do próprio namespace** também estará sujeito ao bloqueio de saída. Configure `REGISTRY_TRUSTED_PROXIES` com o endereço que o registry efetivamente vê para o caminho do proxy. Restrinja quem pode acessar a porta publicada no host; não confie em cabeçalhos encaminhados de clientes que possam contornar o proxy TLS. Quem opera o proxy/encaminhador está fora da fronteira do registry. Para instalações com namespace privado já provisionado por outro supervisor, preserve esses mesmos requisitos de ownership, ingressos e ciclo de vida.

## Lista de destinos

Grave a lista mantida pelo operador em `$keys/egress.allow` e exporte `REGISTRY_EGRESS_ALLOWLIST=/keys/egress.allow` para o launcher. Sem arquivo configurado, ou com arquivo vazio, nenhuma nova saída IP é autorizada. Um caminho configurado mas ilegível ou uma entrada inválida aborta a inicialização. Uma linha por par protocolo/destino; `#` inicia comentário:

```text
# Exemplos com endereços de documentação; substitua pelos endereços autorizados.
tcp 192.0.2.20:5432     # PostgreSQL (também usado pelos utilitários de backup)
udp 192.0.2.53:53       # DNS
tcp 192.0.2.53:53       # fallback DNS sobre TCP
tcp 198.51.100.20:443   # endpoint HTTPS de uma integração
tcp [2001:db8::20]:443  # cliente com rota IPv6 já provisionada
```

Use IPs numéricos e portas exatas; não há wildcard, hostname, resolução implícita, faixa de portas ou CIDR. Para serviços por nome, autorize o resolvedor usado pelo cliente **e** cada IP/porta de serviço; ajuste a lista e reinicie em novo namespace quando os IPs mudarem. Os controles DNS, TLS e de redes permitidas de cada integração continuam em vigor. A lista global não valida hostname, conteúdo nem os destinos acessados por um proxy ou resolvedor autorizado.

Para PostgreSQL use TCP; sockets Unix, inclusive os de PostgreSQL local, resolvers por socket Unix e agentes, ficam indisponíveis. Use DNS sobre IP alcançável no namespace, certificado e nome TLS conforme o DSN, e os binários de backup no `PATH`. Se o `/etc/resolv.conf` do host indicar um stub de loopback, forneça `$keys/resolv.conf` com um resolvedor alcançável e listado; o launcher monta esse arquivo em `/etc/resolv.conf` para os clientes que usam o resolvedor do sistema. Se executar sob supervisor, use pipes ou arquivos para stdin/stdout/stderr; não use socket activation ou journald via descritor de socket. Não compartilhe a conta com serviços auxiliares capazes de agir em nome do registry.

A fronteira cobre tráfego IP do namespace e criação de sockets; ela não é isolamento de arquivos, de IPC genérico ou do host contra código local malicioso. Uma conexão TCP recebida ou um destino autorizado ainda pode transportar dados. Mudanças administrativas feitas por quem controla o host, o namespace, o binário ou o launcher estão fora dessa fronteira.

## Prova local

```sh
GOMAXPROCS=2 CGO_ENABLED=0 go test -p=1 -tags=integration -count=1 ./internal/sandbox
```

A fixture cria dois namespaces descartáveis interligados por `veth`, sem rota externa: testa permissões TCP/UDP por destino, IPv6, bloqueio de sockets Unix em processo filho executado e uma conexão TCP recebida com resposta. Requer `unshare`, `ip` e `nft`; a falta de suporte falha o teste em vez de simulá-lo.

### `pg_dump` e `pg_restore` reais

**Resultado local (2026-12-05 UTC, base `e15532d` com alterações locais):**
PostgreSQL, `pg_dump` e `pg_restore` 18.6. O teste chamou o mesmo
`sandbox.Enter()` usado pelo `registry` antes de executar os dois binários.
O servidor descartável usou autenticação SCRAM-SHA-256 com senha sintética e
escutou em dois IPs do mesmo par `veth`, em namespaces sem rota externa nem
porta publicada. A lista permitiu apenas `tcp 198.18.0.1:5432`.

- No endpoint permitido, `pg_dump` produziu um arquivo custom (`PGDMP`) e
  `pg_restore` concluiu a restauração em um banco vazio distinto. A consulta SQL
  confirmou que as duas linhas restauradas eram idênticas às da origem.
- No endpoint omitido (`198.18.0.3:5432`), que respondeu ao `psql` do lado
  servidor, os dois utilitários falharam por timeout do libpq. A consulta SQL
  confirmou que a tabela não foi criada no destino dessa tentativa e que a
  origem ficou intacta.

`TestPostgresToolsEgress` passou em 4,10 s, seguido pelas verificações SQL.
O ensaio cobre os subprocessos sob nftables, remoção de capacidades e seccomp.
O fluxo de backup do CLI, TLS e o launcher Bubblewrap estão fora deste ensaio.
RootlessKit conectado não foi testado: `rootlesskit` não estava disponível no
`PATH`, embora `slirp4netns` 1.3.7 estivesse instalado.

Para reproduzir em Bash, use `pg_dump`, `pg_restore` e `psql` locais da versão
18, `unshare` com mapeamento subordinado de UID/GID, `ip`, `nft` e um daemon
Docker rootless **já ativo** com a imagem abaixo já em cache. O container é
apenas criado para exportar o filesystem e removido sem iniciar. O servidor
é iniciado pelo script no namespace descartável.

```bash
(
    set -euo pipefail
    umask 077
    work=$(mktemp -d "${XDG_CACHE_HOME:-$HOME/.cache}/registry-pg-egress.XXXXXXXX")
    container=
    docker_local() {
        env -i PATH=/usr/bin:/bin DOCKER_CONFIG="$work" \
            docker -H "unix:///run/user/$(id -u)/docker.sock" "$@"
    }
    cleanup() {
        if [[ -n $container ]]; then docker_local rm -v "$container" >/dev/null; fi
        rm -rf -- "$work"
    }
    trap cleanup EXIT
    docker_local info --format '{{json .SecurityOptions}}' | grep -q '"name=rootless"'
    image=postgres:18.6-alpine3.23@sha256:8c80c49c67052d82f9aaf4ee1f1881c8926b445a1cc916892934845eb8c24204
    container=$(docker_local create --network=none --pull=never "$image")
    mkdir -m 755 "$work/rootfs"
    docker_local export "$container" | (
        umask 022
        tar -xf - --no-same-owner --no-same-permissions -C "$work/rootfs"
    )
    docker_local rm -v "$container" >/dev/null
    container=
    GOTMPDIR="$work" GOMAXPROCS=2 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local \
        go test -p=1 -tags=integration -c -o "$work/sandbox.test" ./internal/sandbox
    bash internal/sandbox/testdata/postgres-veth.sh "$work/sandbox.test" "$work/rootfs" "$work"
)
```
