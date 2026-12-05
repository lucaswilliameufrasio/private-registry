# Preparar uma release local

Requer Linux, Bash para os exemplos, Python 3.12+, OpenSSL com Ed25519, Git e
o Go exato da diretiva `toolchain` em `go.mod`. Use um cache Go já preenchido
com os módulos de ambas as revisões; o build roda com proxy e download
desligados e não usa as configurações Go do operador.

1. Na raiz deste repositório, crie uma área privada de trabalho e gere a
   chave exclusiva para o ensaio. Use os caminhos de cache da sua instalação;
   os comandos abaixo consultam os padrões do Go com a configuração
   persistente desabilitada.

   ```bash
   umask 077
   work=$(mktemp -d)
   modules=$(GOENV=off GOTOOLCHAIN=local go env GOMODCACHE)
   cache=$(GOENV=off GOTOOLCHAIN=local go env GOCACHE)
   openssl genpkey -algorithm Ed25519 -out "$work/rehearsal.key"
   openssl pkey -in "$work/rehearsal.key" -pubout -out "$work/rehearsal.pub"
   ```

2. Prepare o candidato num diretório novo. O modo padrão usa os arquivos de
   build rastreados e os novos não ignorados do worktree, inclusive correções
   locais. Não edite esses arquivos durante a cópia. Para uma referência Git
   imutável, use `--revision COMMIT`. Para outra versão, forneça notas cujo
   primeiro título seja `# VERSION`. Antes de `prepare`, defina `runtime`
   para o diretório com os dois tars confiáveis (veja [Runtime da imagem
   para `prepare`](#runtime-da-imagem-para-prepare)).

   ```bash
   (cd "$runtime" && sha256sum -c SHA256SUMS)
   python3 -B release/release.py prepare \
      --version 0.1.0-rc.1 --notes release/NOTES.md \
      --module-cache "$modules" --build-cache "$cache" \
      --runtime-amd64 "$runtime/amd64.tar" --runtime-arm64 "$runtime/arm64.tar" \
     --signing-key "$work/rehearsal.key" "$work/candidate"
   python3 -B release/release.py verify \
     --public-key "$work/rehearsal.pub" "$work/candidate"
   ```

   Espere `Bundle signature and SHA-256 hashes verified.` A chave pública do
   ensaio só serve para esses pacotes locais. A chave privada fica fora dos
   artefatos. O `base_commit` identifica a base Git; no modo worktree a
   identidade do código copiado é `source_sha256`, não apenas o commit.

3. Para checar a reprodução, repita `prepare` com os mesmos insumos e um
   diretório de saída diferente; compare `SHA256SUMS` e `SHA256SUMS.sig` com
   `cmp`. Use a mesma versão de Go, Python/zlib, conteúdo dos arquivos
   fonte, launcher, documentação e os mesmos dois tars de runtime. O
   `build.json` registra o SHA-256 de cada tar e as versões dos pacotes APK.
   A assinatura Ed25519 é determinística com a mesma chave. A SBOM lista
   os módulos Go ligados, a biblioteca padrão e os pacotes APK de cada
   imagem. Ela não inclui ferramentas do host.

4. Prepare o pacote da base local e rode o ensaio com os dois pacotes
   verificados. Se a revisão histórica não contém o launcher, `prepare`
   produz o manifesto legado sem empacotar um launcher de outra revisão.
   `verify` aceita esse formato para usar o pacote como origem do ensaio.

   ```bash
   printf '# 0.1.0-rc.0\n\nReferência para o ensaio (e15532d).\n' > "$work/previous.md"
   python3 -B release/release.py prepare \
      --revision e15532d --version 0.1.0-rc.0 --notes "$work/previous.md" \
      --module-cache "$modules" --build-cache "$cache" \
      --runtime-amd64 "$runtime/amd64.tar" --runtime-arm64 "$runtime/arm64.tar" \
      --signing-key "$work/rehearsal.key" "$work/previous"
   python3 -B release/drill.py --public-key "$work/rehearsal.pub" \
     "$work/previous" "$work/candidate"
   ```

   Espere duas recusas de `migrate` antes de qualquer alteração nos dados:
   uma em uma rede descartável pertencente a outro namespace de usuário e
   outra em um namespace compatível, mas sem `nft`. As sondas só têm acesso
   de escrita ao diretório descartável de dados. Para os pacotes dos passos
   acima, espere `Upgrade: schema 47 -> 51`, `Previous server refused the
   upgraded schema.` e `Rollback: schema 47`. O ensaio exige `/usr/bin/python3`,
   `unshare`, `ip`, `bwrap` e `nft`. Execute a partir do host, como usuário
   sem privilégios. Cada invocação roda num namespace descartável sem rede
   externa. O cheque HTTP usa a única exceção TCP habilitada no allowlist
   da fixture: seu endereço e porta de loopback. A chave mestra, o banco,
   os snapshots e as credenciais do ensaio são descartáveis.

## Runtime da imagem para `prepare`

Em um preparo offline, use dois tars locais **não comprimidos**, de origem
confiável, com `nftables`, seu loader/bibliotecas e o inventário apk em
`lib/apk/db/installed`. Arquive os tars e seus hashes junto aos insumos de
build. Esta é uma forma de materializá-los pela primeira vez, usando um
Alpine 3.24 nativo de origem verificada já importado no Docker rootless e o
repositório oficial assinado. O apk instala para ambas as plataformas sem
executar os binários do alvo. Passos de aquisição podem selecionar versões
novas; para reproduzir um pacote, use os tars exatos arquivados.

```bash
runtime="$work/runtime"
mkdir -p "$runtime"/{amd64,arm64}
docker --context rootless run --rm --pull=never \
  --mount "type=bind,src=$runtime,dst=/runtime" alpine:3.24 sh -ec '
  for pair in amd64:x86_64 arm64:aarch64; do
    target=$1/${pair%:*}
    arch=${pair#*:}
    mkdir -p "$target/etc/apk/keys"
    cp -L /usr/share/apk/keys/"$arch"/* "$target/etc/apk/keys/"
    apk --root "$target" --arch "$arch" --initdb --no-scripts --no-cache \
      --repositories-file /dev/null \
      -X https://dl-cdn.alpinelinux.org/alpine/v3.24/main add nftables
  done
' sh /runtime
for arch in amd64 arm64; do
  tar --format=pax --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
    --pax-option=delete=atime,delete=ctime -C "$runtime/$arch" \
    -cf "$runtime/$arch.tar" .
done
(cd "$runtime" && sha256sum amd64.tar arm64.tar > SHA256SUMS)
```

## Binários Linux

Verifique o pacote antes de usar. `registry` exige Linux com namespaces de
usuário e rede não privilegiados, nftables (`inet`/conntrack) e seccomp com
sincronização de threads. Instale no host `nft`, `unshare`, `ip` e Bubblewrap.
`registryctl` é um cliente separado e roda diretamente.

Para uma instalação SQLite local, com caminhos absolutos e ambiente de
serviço dedicado, inicialize os diretórios de dados e chaves separadamente.
Use o launcher assinado do pacote:

```bash
bundle="$work/candidate"
arch=amd64 # em aarch64, use arm64
data="$work/data"
keys="$work/keys"
install -d -m 700 "$data" "$keys"
registry_offline() {
  unshare --user --map-root-user --net -- /bin/sh -ec \
    'ip link set lo up; exec "$@"' sh /bin/sh "$bundle/registry-sandbox.sh" \
    "$bundle/registry-linux-$arch" "$data" "$keys" "$@"
}
registry_offline init-master-key
registry_offline migrate
registry_offline bootstrap-admin
```

Use um namespace novo por comando, inclusive para `serve` e operações
administrativas. Para servir tráfego, veja `docs/egress-sandbox.md` no
checkout para provisionar a rede privada e o ingresso via RootlessKit. No
launcher os caminhos internos são `/data` e `/keys`; a chave mestra fica
em `/keys/master.key`. Ausência de allowlist significa saída negada por padrão.

## Imagem

`private-registry.oci.tar` é um OCI Image Layout compactado por camada.
Use um importador compatível com OCI archives. O Docker 29 rootless com
armazenamento containerd carrega as duas plataformas e imprime os IDs sem
tags. Use `docker --context rootless image inspect --format
'{{.Os}}/{{.Architecture}}' ID` para escolher o ID nativo.

```bash
docker --context rootless image load -i "$work/candidate/private-registry.oci.tar"
image=sha256:... # ID da plataforma nativa impresso pelo load
data="$work/image-data"
keys="$work/image-keys"
install -d -m 700 "$data" "$keys"
registry_image_offline() {
  docker --context rootless run --rm --pull=never --network none \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add SETPCAP --read-only \
    --mount "type=bind,src=$data,dst=/data" \
    --mount "type=bind,src=$keys,dst=/keys" "$image" "$@"
}
registry_image_offline init-master-key
registry_image_offline migrate
```

A imagem inclui `nft` e as bibliotecas Alpine, além dos mesmos executáveis
assinados do pacote. O UID 0 **é mapeado** para o usuário do daemon rootless
no host. O processo usa `NET_ADMIN` para instalar a política e `SETPCAP` para
descartar suas capacidades antes de entrar na aplicação. Mantenha o perfil
seccomp do runtime e um namespace de rede privado, pertencente ao namespace
de usuário do processo. Não use rede do host, `--privileged` ou um namespace
de outra aplicação. `registry migrate` é explícito e anterior a `serve`.

Para conferir o `serve` **offline** nos mesmos diretórios descartáveis,
permita somente a conexão do cliente de smoke no loopback. Use uma imagem
cliente confiável já disponível no Docker rootless, como o `alpine:3.24`
usado para preparar os tars. O smoke verifica se o cliente fornece o applet
`wget` antes de iniciar o registry; o pacote do registry não precisa incluí-lo.

```bash
(
  set -euo pipefail
  smoke_image=$(docker --context rootless image inspect --format '{{.Id}}' alpine:3.24)
  docker --context rootless run --rm --pull=never --network none \
    --entrypoint /bin/busybox "$smoke_image" --list | grep -Fx wget

  printf 'tcp 127.0.0.1:8080\n' > "$keys/loopback.allow"
  container=$(docker --context rootless run --detach --pull=never --network none \
    --cap-drop ALL --cap-add NET_ADMIN --cap-add SETPCAP --read-only \
    --mount "type=bind,src=$data,dst=/data" \
    --mount "type=bind,src=$keys,dst=/keys" \
    -e REGISTRY_LISTEN_ADDRESS=127.0.0.1:8080 \
    -e REGISTRY_CANONICAL_ORIGIN=https://registry-release.invalid \
    -e REGISTRY_ASSET_ORIGIN=https://assets-release.invalid \
    -e REGISTRY_TRUSTED_PROXIES=127.0.0.1 \
    -e REGISTRY_EGRESS_ALLOWLIST=/keys/loopback.allow "$image" serve)
  trap 'docker --context rootless stop "$container"; docker --context rootless rm "$container"' EXIT
  timeout 20s bash -o pipefail -c '
    until docker --context rootless logs "$1" 2>&1 | grep "registry HTTP server listening"; do
      sleep 0.25
    done
  ' bash "$container" || {
    docker --context rootless logs "$container" >&2
    exit 1
  }
  for endpoint in livez readyz; do
    response=$(docker --context rootless run --rm --pull=never --network "container:$container" \
      --cap-drop ALL --read-only --entrypoint /bin/busybox "$smoke_image" wget \
      -Y off -T 5 -S -O /dev/null "http://127.0.0.1:8080/$endpoint" 2>&1) || {
        printf '%s\n' "$response" >&2
        exit 1
      }
    printf '%s\n' "$response" | grep -E '^[[:space:]]*HTTP/1\.[01] 204([[:space:]]|$)'
  done
)
```

Espere HTTP 204 nos dois endpoints. Para servir tráfego em outro perfil de
runtime, valide o ownership da rede, o ingresso e os destinos autorizados.
Para conexões TLS de saída, monte um bundle de CAs confiável em
`/etc/ssl/certs/ca-certificates.crt`. A imagem mínima não fornece clientes
PostgreSQL para backup ou restauração.
