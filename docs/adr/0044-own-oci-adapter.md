# ADR 0044 — Adapter OCI próprio com commit transacional

- **Status:** Experimental, opt-in (`REGISTRY_EXPERIMENTAL_OCI=true`); validado com ORAS, Docker rootless e fetch isolado por containerd.
- **Data:** 2026-11-11
- **Substitui a direção de:** [ADR 0005](0005-oci-engine-selection.md) (Distribution atrás de gateway permanece não adotado)

## Contexto

Os spikes 0.5–0.12 mostraram que um motor OCI externo atrás de gateway não ordena o commit remoto em relação à revogação de permissão: o motor pode concluir um push depois de a revogação ser reconhecida. O ADR 0005 deixou como alternativa um adapter próprio que movesse commit, tag e visibilidade para uma transação local.

## Decisão

Implementar o protocolo OCI Distribution dentro do registry (`internal/oci`, rotas `/v2/`), sem processo externo:

- **Blobs** vão para o object store compartilhado (filesystem ou S3), endereçados por workspace + SHA-256. A pertença de um blob a um repositório é uma linha em `registry_oci_blobs`; conhecer o digest sozinho não dá leitura nem permite referenciá-lo em manifest.
- **Manifests** (≤ 4 MiB) ficam no banco, com suas arestas em `registry_oci_manifest_references`; **tags** em `registry_oci_tags`, por `(repositório, nome da imagem, tag)`.
- **Todo commit** (registro de blob, manifest, movimento de tag, auditoria) acontece dentro de `WithOCIWriteTokenTransaction`, a mesma transação que revalida token, usuário ativo, membership e grant `publisher` sob o lock de coordenação de autorização. Uma revogação reconhecida antes do commit faz o commit falhar; não existe janela em que um motor externo conclua sozinho. Isso atende à condição 1–2 do ADR 0005 por construção, para uma instância ativa.
- **Uploads** são sessões em memória com arquivo em `<data>/oci-staging`, exclusivas do usuário e repositório que as abriram. O digest declarado é verificado sobre todos os bytes antes de qualquer gravação no object store. Sessões não sobrevivem a restart (o staging é esvaziado na inicialização e o cliente reenvia o blob); expiram após 1 h ociosas.
- **Nome do repositório para o cliente:** `<host>/<workspace-id>/<repository-id>/<imagem>`, com a imagem podendo ter vários segmentos.
- **Autenticação:** o token do registry como senha de Basic (o que `docker login`/`oras login` enviam; o usuário é ignorado) ou como Bearer. Token de escrita OCI (`prow_…`, emitido em `POST /api/v1/workspaces/{w}/repositories/{r}/oci-write-tokens` com MFA recente) autoriza push; ele só lê conteúdo se o dono tiver também grant `reader` — sem ele, apenas `HEAD` de blob e progresso de upload, que o push exige. Token pessoal de leitura autoriza pull.
- **Formato `oci`** entra no CHECK de `registry_repositories` (migration v41, rebuild dedicado no SQLite) e as tabelas na v42.
- Repositórios de formatos opt-in (`cargo`, `npm`, `pub`, `oci`) agora podem ser criados pela API **somente** quando o adapter correspondente está habilitado no processo.

## Ciclo de vida (2026-11-12, migration v43)

- **Quota lógica.** Blobs (uma vez por repositório em que aparecem) e documentos de manifest contam contra os tetos de repositório e workspace do ADR 0018, na mesma transação que revalida o token. Os demais formatos também passam a contar o uso OCI no teto do workspace. Reenviar um blob que o repositório já tem não é cobrado de novo. Bytes em staging de upload não são reservados: o teto é aplicado ao concluir o blob. Excesso responde `403 DENIED` pelo protocolo.
- **Tags imutáveis**, por repositório: `GET`/`PUT /api/v1/workspaces/{w}/repositories/{r}/oci-policy` com `immutable_tags` e `expected_revision` (revisão otimista; 0 é "nunca configurado"). Com a opção ligada, mover uma tag para outro digest responde `403 DENIED`; reenviar o mesmo digest e criar tags novas continuam permitidos. Ligar a opção não altera tags existentes.
- **Exclusão** pela API de gestão, nunca pelo protocolo (`DELETE` de `/v2/` segue 405, porque token de escrita não remove conteúdo): `DELETE .../oci-tags/{tag}?image=<nome>` e `DELETE .../oci-manifests/{digest}`, que remove também as tags do repositório que apontam para ele e recusa (`409 manifest_in_use`) um manifest listado por um índice. Exige owner ou administrador do workspace, CSRF e MFA recente, e é auditado. Uma tag imutável pode ser retirada assim.
- **Coleta.** A cada hora o `serve` remove a pertença de blobs que nenhum manifest publicado do repositório referencia e que têm mais de 24 h (carência para pushes em andamento; reenviar ou montar um blob reinicia a carência no destino). A coleta serializa com a publicação para não remover uma pertença em uso. Isso libera quota e acesso no repositório. O objeto compartilhado continua disponível para outros repositórios que o referenciam; a remoção física cabe à coleta offline.

## Revisão humana (2026-11-12, migration v44)

- `GET`/`PUT .../oci-review-policy` liga a revisão no repositório (a mesma flag `review_required` dos outros formatos, com revisão otimista e MFA recente).
- Com revisão ligada, um manifest que o repositório ainda não publicou não é publicado no push: fica como submissão pendente e o cliente recebe `403 DENIED` dizendo que aguarda revisão. Repetir o push não duplica a pendência. Retag de um digest já publicado não passa por revisão.
- Blobs enviados para uma submissão pendente não são legíveis por leitores, nem por digest: com revisão ligada, só blobs referenciados por um manifest publicado são servidos. Quem publica continua vendo a existência dos próprios blobs (o `HEAD` que o push usa).
- Owners e administradores do workspace listam (`GET .../oci-reviews`), baixam o documento como anexo (`.../oci-reviews/{id}/manifest`) e decidem (`POST .../approve` ou `/reject`, com CSRF e MFA recente). Quem enviou nunca decide a própria submissão (também garantido por `CHECK` no banco).
- A aprovação publica o manifest e move a tag na mesma transação, depois de conferir de novo que quem enviou ainda tem grant `publisher` e está ativo, que tudo o que o manifest referencia continua no repositório, a quota e a regra de tags imutáveis. Se algo mudou, responde `409 review_stale` e nada é publicado.
- Submissões pendentes contam na quota. A aprovação troca a cobrança pendente pela publicada na mesma transação. Uma submissão pendente não fixa seus blobs após a carência; se algum deles for coletado, a aprovação exige que ele seja reenviado. Decisões são auditadas.

## Mount de blobs e referrers (OCI Distribution 1.1)

- `POST /v2/<nome>/blobs/uploads/?mount=<digest>&from=<origem>` usa o token de escrita do **destino**. Na transação de commit, o dono do token deve ter grant `reader` na **origem** e o blob deve estar legível pela política de revisão da origem. O mount só reutiliza objetos do mesmo workspace. Origem ausente, inacessível, fora do workspace ou blob não visível resultam no mesmo `202` de upload normal. Um mount bem-sucedido retorna `201` com o digest e a URL do blob.
- O mount registra e audita a pertença no destino, sem copiar bytes. A nova pertença conta contra as quotas lógicas do repositório e workspace uma vez. A revisão no destino continua valendo: montar um blob não publica um manifest nem torna o blob legível ali antes da publicação exigida pela política.
- `GET /v2/<nome>/referrers/<digest>` exige leitura no repositório e retorna um índice OCI de manifests e índices OCI **publicados** com aquele `subject`. O namespace de digest é o mesmo de `GET /manifests/<digest>`: por repositório do registry; o segmento da imagem escopa as tags. A resposta inclui descritores, metadados, filtro exato `artifactType` e paginação por `Link`. O cabeçalho `OCI-Subject` confirma a associação em um push publicado.
- A migração 51 exige a 50 e preenche o índice de referrers na transação da migração, a partir dos manifests publicados, sem alterar seus bytes nem os objetos. Execute `registry migrate` com o servidor parado. A consulta usa o índice por repositório, subject e digest, com um segundo índice para `artifactType`, e lê apenas os manifests da página e uma linha de antecipação. Republicar os mesmos bytes com um media type diferente do persistido é rejeitado.
- O `subject` é uma associação fraca: pode ser publicado depois do referrer e sua exclusão não remove nem retém o referrer. O endpoint nunca consulta outro repositório para resolver o `subject`. Excluir o manifest referrer o retira da consulta; excluir só uma tag não o retira.
- A migração 51 preenche o índice de referrers a partir dos manifests persistidos, sem regravá-los. A consulta filtra por repositório, subject e tipo de artefato no banco, tem deadline e solicita no máximo 101 manifests. O limite de bytes pode encurtar a página retornada ao cliente; o driver PostgreSQL ainda pode consumir os corpos restantes dessa consulta ao fechar o resultado.

## Limites conhecidos

- **Sem reserva de identidade** para OCI (nomes de imagem não são reservados antes do push).
- A revisão não usa o papel de revisor explícito dos outros formatos: quem revisa é owner ou administrador do workspace.
- **Espaço físico só é recuperado offline**, por `registry collect-objects --apply` com o servidor parado ([ADR 0047](0047-offline-object-maintenance.md)).
- **Recuperação:** `backup` e `restore-backup` incluem metadados e blobs OCI referenciados ([ADR 0048](0048-encrypted-installation-backups.md)). A restauração completa foi exercitada localmente. Os conjuntos seletivos de recovery anteriores não incluem OCI.
- `_catalog` não existe.
- **Tamanho de blob** limitado por `REGISTRY_MAX_UPLOAD_BYTES` (teto 1 GiB); layers maiores são recusadas. O staging pode ocupar até `sessões × limite` (sessões = 4 × `REGISTRY_MAX_CONCURRENT_UPLOADS`, máximo 64).
- `/v2/` sem repositório não consegue validar o token (tokens são por repositório): `docker login` "funciona" com qualquer senha e a recusa aparece no primeiro push/pull.
- A autorização de leitura é verificada no início da requisição; uma revogação durante um download em andamento não o interrompe.
- Uma instância ativa. Sessões de upload em memória não funcionam com várias instâncias.

## Evidência

- `internal/oci`: publicação, leitura, índice multi-plataforma, capacidade, isolamento entre repositórios e revogação entre upload e commit, em SQLite e PostgreSQL real; três repetições com race.
- `internal/server`: jornada HTTP (upload em chunks e monolítico, chunk fora de ordem, digest divergente, manifest com layer ausente/estrangeira, media type, tags e paginação, tokens trocados entre repositórios, revogação durante push, publisher sem reader, rotas e criação de repositório ausentes sem opt-in); três repetições com race.
- Os testes de mount e referrers cobrem isolamento entre repositórios, revogação do leitor na origem, revisão nas duas pontas, filtro e paginação. Em SQLite e PostgreSQL, os testes de lifecycle e revisão cobrem quota de mount, coleta da pertença de origem sem afetar a do destino e descoberta após aprovação.
- `cmd/registry`: `serve` real atrás de TLS local com **ORAS 1.3.4**: push recusado com token de leitura e com token desconhecido, push, pull com conferência de bytes, listagem de tags, retag e pull anônimo recusado; três repetições com race.
- A jornada ORAS também cobre `attach`, descoberta filtrada pela API e cópia recursiva entre repositórios com mount confirmado pela auditoria. O teste fornece os tokens por cabeçalhos distintos, pois o ORAS só tenta mount quando as opções de credencial coincidem. **containerd 2.4.2**, em processo independente com socket e armazenamento temporários, recusou fetch anônimo e conferiu os bytes de um manifest Docker schema 2 e de sua configuração após fetch autenticado.

A jornada `TestExperimentalOCIServeDockerJourney`, habilitada por `OCI_TEST_DOCKER=1`, passou com Docker rootless local: importação, login, push negado com token de leitura, push autorizado, remoção da cópia local, pull e conferência do conteúdo.

Não comprovado: unpack/execução em containerd, Podman, Buildx ou imagens reais multi-arquitetura por cliente; layers grandes; S3 real; crash no meio de upload ou commit; concorrência de push da mesma tag.
