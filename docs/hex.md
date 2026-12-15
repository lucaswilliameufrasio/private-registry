# Repositório Hex privado

Ative `REGISTRY_HEX_ENABLED=true`, execute a migração normal e crie um
repositório com `format: "hex"`. O nome do repositório usado pelo Mix é o
slug cadastrado. Conceda `publisher` a quem submete os pacotes e `reader`
a quem os consumirá. A entrega Hex é sempre autenticada.

## Publicar um tarball

1. No projeto, execute `mix hex.build --output pacote.tar`. Para dependências
   privadas, declare o `repo` no `mix.exs` **do próprio pacote**, inclusive
   quando a dependência for transitiva.
2. Envie os bytes de `pacote.tar` para `POST $API/releases`, onde `$API` é
   `/api/v1/workspaces/{workspaceID}/repositories/{repositoryID}/hex`. Use HTTPS
   na origem canônica, com sessão MFA recente, os cookies de sessão e CSRF,
   `Origin` igual à origem do registry e `X-CSRF-Token` igual ao cookie CSRF.
   Para `curl`, o corpo é `--data-binary @pacote.tar`. A resposta contém
   `release_id`, estado e digest. Um retry pelo mesmo publicador com os mesmos
   bytes retorna o recibo existente. Enquanto a gravação estiver em curso,
   outro envio da mesma versão recebe conflito e pode tentar novamente. Uma
   versão pendente ou aprovada não aceita troca de conteúdo.
3. Um proprietário ou administrador do workspace diferente do publicador
   lista os pendentes com `GET $API/reviews` e recupera o tarball em
   `GET $API/reviews/{release_id}/archive`. Para avançar na listagem, passe
   `?after={último_release_id}`. Após inspecionar o tarball, use
   `POST $API/reviews/{release_id}/approve` ou `/reject` com sessão MFA recente.
   A aprovação exige uma chave configurada e a concessão original do publicador
   ainda ativa. A rejeição libera a vaga e o nome/versão para um novo envio
   com bytes corrigidos. O recibo rejeitado e seu tarball continuam disponíveis
   para auditoria; o retry dos mesmos bytes pelo mesmo publicador, sem outra
   tentativa ativa, devolve o recibo rejeitado.

As quotas em bytes do workspace e do repositório incluem reservas vigentes e
todos os tarballs de recibos retidos, inclusive os rejeitados. Sem quota
configurada, o Hex aplica limites próprios de 1 GiB por repositório e 4 GiB
por workspace aos bytes Hex. Se um envio for
interrompido, a reserva expira em até 30 segundos. Um objeto gravado sem
recibo finalizado é elegível para a coleta offline após o período de carência;
ele não é exigido no backup.

O servidor recebe tarballs Hex v3 de até 8 MiB (ou o limite da instalação, se
menor). O adapter aceita versões SemVer completas sem metadados de build e
arquivos/diretórios regulares, com limites de descompressão. O API de
publicação nativo do Hex e a distribuição de documentação não fazem parte
deste fluxo.

## Configurar o Mix e rotacionar chaves

O proprietário ou administrador cria a chave com `POST $API/keys` e consulta
`GET $API/keys` para obter o nome assinado (`repository`), as URLs de consumo,
as chaves públicas PEM e seus fingerprints SHA-256 (`sha256_pem`). Distribua
a PEM e seu fingerprint por meio confiável. O fingerprint identifica os bytes
da PEM retornada pelo API.

Com uma chave PEM verificada e um token pessoal de leitura do repositório:

```sh
mix hex.repo add "$REPOSITORY" "$REPOSITORY_URL" \
  --public-key "$TRUSTED_PEM_FILE" --auth-key "$REGISTRY_READ_TOKEN"
mix deps.get
```

Use o mesmo valor de `$REPOSITORY` no `repo:` do `mix.exs`. A URL deve incluir
o ID da geração de chave retornada pelo API; as duas gerações assinam o catálogo
corrente durante a sobreposição. Para rotacionar, crie a segunda chave,
distribua a nova PEM e a nova URL, atualize e verifique os clientes e só então
retire a anterior com `DELETE $API/keys/{key_id}`. Retirar a chave encerra
o serviço da URL antiga; clientes ainda configurados com ela precisam mudar
de URL e PEM.

## Configurar o Rebar3

Em um projeto que resolve dependências desse registry, adicione ao
`rebar.config` o repositório e a PEM confiável. O exemplo usa `replace` para
que a resolução consulte somente o repositório privado.

```erlang
{hex, [{repos, replace, [#{
    name => <<"seu-slug">>,
    repo_url => <<"https://registry.example/hex/WORKSPACE/REPOSITORY/KEY">>,
    repo_public_key => <<"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n">>,
    repo_verify => true,
    repo_verify_origin => true
}]}]}.
```

Guarde o token pessoal de leitura no `hex.config` privado da configuração
global do Rebar3, sem incluí-lo no `rebar.config` versionado:

```erlang
#{<<"seu-slug">> => #{repo_key => <<"TOKEN_DE_LEITURA">>}}.
```

Execute `rebar3 compile`. A configuração foi verificada localmente com
Rebar3 3.25.1 e OTP 28.4.

## Recuperação

As chaves de assinatura são cifradas no banco pela chave mestra da instalação.
O backup da instalação inclui o banco e os tarballs referenciados; preserve a
chave mestra à parte, conforme o procedimento de recuperação da instalação.
Restaure o banco e os objetos com a mesma chave mestra e mantenha o hostname
original para conservar as URLs já configuradas nos consumidores.

### Ensaio local de perda da origem

`TestHexPostgresRemoteRecoveryAfterSourceLoss` usa PostgreSQL real e um bucket
S3 descartável no Floci local. A jornada publica dois pacotes transitivos
montados com `mix hex.build`, verifica que ficam ocultos até a revisão por
outro usuário, testa a sobreposição de chaves e retira a geração antiga.

O teste envia ao bucket um fullbackup cifrado com age, com o banco e três
tarballs (dois aprovados e um em revisão). Antes da verificação e da
restauração, ele encerra o servidor da origem, remove o contêiner PostgreSQL
e apaga os objetos, o staging e a cópia local da chave mestra da origem.
A identidade age e uma cópia da chave mestra são mantidas fora da origem.

No destino vazio, o teste verifica o backup, restaura a instalação e resolve,
compila e executa os pacotes com um Mix sem cache, usando o mesmo token de
leitura e a PEM fixada antes da perda. Só a origem HTTPS de teste muda; o
caminho da geração é preservado. A PEM antiga e a identidade age errada são
rejeitadas. O pacote pendente continua indisponível no catálogo, e seu tarball
permanece acessível para revisão.

Com as imagens fixadas de PostgreSQL e Floci já no Docker local, `pg_dump` e
`pg_restore` da mesma versão major do servidor e Mix com Elixir 1.19.5 e OTP
28.4 no `PATH`, rode com o diretório de archives do Hex 2.5.1:

```sh
HEX_TEST_MIX_ARCHIVES="$HOME/.cache/private-registry-verify-e15532d/mix-archives" \
  GOMAXPROCS=2 go test -p=1 -tags=integration ./internal/server \
  -run '^TestHexPostgresRemoteRecoveryAfterSourceLoss$' -count=1 -v -timeout=5m
```

`make check-hex` e o fixture Mix usam o mesmo baseline: Hex 2.5.1, Elixir
1.19.5 e OTP 28.4. Ambos consultam `HEX_TEST_MIX_ARCHIVES` ou, na falta dele,
`$HOME/.mix/archives`.
O ensaio chama o `fullbackup` e o handler HTTP diretamente, com S3 emulado.
Ele não mede RPO/RTO de produção nem testa os subcomandos do binário,
falha de host físico, provedor S3 real ou manutenção do hostname por DNS.
