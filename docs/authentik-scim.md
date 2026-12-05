# Authentik OIDC e SCIM

A integração é opt-in e usa a migration **49**, depois da 48 (Hex). A 49 é forward-only para preservar trilhas de origem, auditoria e invalidação. Suporta uma integração Authentik por instalação. OIDC autentica via Authorization Code + PKCE S256 e RS256; o registry resolve `sub` pelo vínculo `(authentik, issuer, subject)` a partir do `externalId` da conta SCIM. Nome e e-mail nunca vinculam uma conta local. A política MFA local continua valendo depois do login federado.

## Configuração

1. Em Authentik 2026.8.3, use um cliente OIDC confidencial com assinatura RS256, `sub_mode=hashed_user_id`, e registre a URI exata `https://registry.example/api/v1/auth/authentik/callback`. Use o issuer completo da aplicação, com a barra final se anunciada no discovery. A entrada de login é `/api/v1/auth/authentik/start`.
2. Configure o SCIM de saída em `https://registry.example/scim/v2`, modo bearer e mapeamentos padrão User/Group: `externalId` usa `uid` para usuários e UUID para grupos. No Authentik, restrinja os usuários com as políticas da aplicação ligada ao provider SCIM e configure também `group_filters` no provider com os mesmos UUIDs de grupos planos usados no reconciliador. As políticas da aplicação, sozinhas, não restringem o envio de grupos. Use associações diretas e exclua contas de serviço Authentik. O endpoint aceita POST/GET/PUT/PATCH/DELETE em `Users` e `Groups`, filtros simples `eq`, paginação e `ServiceProviderConfig`. Atributos de perfil extras dos mapeamentos padrão são tolerados; não gravam e-mail verificado, senha ou grupos aninhados.
3. Configure as seguintes opções do registry. Os três arquivos de credencial devem ter valores distintos e permissões privadas.

   | Variável | Valor |
   | --- | --- |
   | `REGISTRY_AUTHENTIK_ENABLED` | `true`; padrão desativado |
   | `REGISTRY_AUTHENTIK_ISSUER` | Issuer HTTPS completo do provider OIDC |
   | `REGISTRY_AUTHENTIK_CLIENT_ID` | ID do cliente OIDC |
   | `REGISTRY_AUTHENTIK_CLIENT_SECRET_FILE` | Arquivo com secret do cliente OIDC |
   | `REGISTRY_AUTHENTIK_SCIM_TOKEN_FILE` | Arquivo com bearer exclusivo do provider SCIM |
   | `REGISTRY_AUTHENTIK_SNAPSHOT_TOKEN_FILE` | Arquivo com bearer exclusivo do reconciliador |
   | `REGISTRY_AUTHENTIK_ALLOWED_NETWORKS` | CIDRs permitidos para a origem OIDC |
   | `REGISTRY_AUTHENTIK_CA_FILE`, `REGISTRY_AUTHENTIK_DNS_SERVER` | CA privada e DNS dedicado, se usados |
   | `REGISTRY_AUTHENTIK_SNAPSHOT_INTERVAL` | Idade máxima do snapshot: padrão `10m`, faixa `1m`–`1h` |
   | `REGISTRY_AUTHENTIK_SYNC_GRACE` | Prazo após a falha: padrão `1h`, faixa `1m`–`24h` |

   Os bearers devem ter de 32 a 256 caracteres. A troca é feita por arquivo e restart coordenado; o processo não recarrega os arquivos em uso. As rotas de máquina exigem o host canônico e TLS direto ou proxy TLS já confiável. Com o sandbox de egress, autorize também as conexões OIDC e DNS necessárias nele.
4. Agende o reconciliador externo num host Linux com Python 3, com intervalo menor que a idade máxima configurada, por exemplo a cada 2 minutos para o padrão de 10. Passe um `--group` por UUID do escopo. A credencial da API Authentik precisa apenas consultar os grupos e usuários desse escopo; não reutilize o bearer SCIM. Use relógios sincronizados.

   ```sh
   python3 scripts/authentik-reconcile.py \
     --authentik https://authentik.example \
     --registry https://registry.example \
     --authentik-token-file /run/secrets/authentik-api-reader \
     --snapshot-token-file /run/secrets/registry-snapshot \
     --group 11111111-1111-4111-8111-111111111111
   ```

   Use `--authentik-ca-file` e `--registry-ca-file` para CAs privadas. Sucesso retorna código `0`. O reconciliador lê duas vezes grupos e usuários pela API Authentik, verifica concordância e envia um snapshot completo com a revisão lida **antes** da coleta. A coleta roda em processo supervisionado até o prazo de 75 segundos da execução; o prazo para concluir junto ao registry é de 90 segundos, incluindo eventual registro de falha. Uma entrega concorrente invalida a revisão; a próxima execução coleta tudo de novo. Resposta incompleta, grupo configurado ausente ou API indisponível não viram uma lista vazia de remoções. Revise o escopo quando um grupo for removido intencionalmente. Nenhuma conta gerenciada começa a autenticar antes do primeiro snapshot válido.

## Acesso, saúde e recuperação

- Um administrador local da instalação, com sessão, CSRF e MFA recente, pode usar `PUT /api/v1/admin/scim/mappings`. Corpo: `external_group_id`, `workspace_id`, `repository_id`, `enabled`. A associação fornece apenas o grant `reader` ao membro **já ativo** no workspace. Cada origem tem grant próprio e aparece como `scim_mapping_id` na listagem de grants. Remover o usuário do grupo ou desabilitar o mapeamento revoga apenas aquela origem. Tokens vinculados a um grant revogado não passam a usar outro grant automaticamente.
- `active:false` e DELETE suspendem a autorização humana e revogam sessões, tokens pessoais/de protocolo e links de recuperação. Uma publicação invalidada do titular não pode ser liberada mesmo após a reativação; o procedimento para um novo envio depende do formato. A conta local de emergência, contas de serviço independentes e conteúdo público não passam pelo estado do diretório. Links privados assinados já emitidos conservam a validade original.
- `GET /api/v1/admin/scim` mostra a última reconciliação, prazo do snapshot, motivo/início da falha, prazo do bloqueio e IDs afetados. A API de máquina em `/api/v1/scim/reconciliation` permite ler o estado, registrar falha observada e entregar um snapshot. Apenas um snapshot completo bem-sucedido renova o prazo. Silêncio de eventos SCIM e `sync/status=info` não contam como saúde. Durante a carência não há expansão de grants derivados. Ao vencer a carência ou a exceção, a autorização da conta gerenciada é negada, inclusive no startup e durante atrasos na varredura. O worker registra as suspensões e revoga credenciais em transações por conta; o status materializado e a auditoria podem aparecer depois da recusa. Uma mudança na carência configurada durante a falha só vale depois da reconciliação.
- Um snapshot válido corrige os dados da integração e remove o bloqueio dos usuários que o diretório confirma como ativos. Sessões/tokens revogados continuam revogados. Durante o bloqueio, o administrador local pode usar `POST /api/v1/admin/scim/users/{userID}/exception` com `reason` e `minutes` (1–60), após MFA recente e com CSRF. A exceção tem auditoria, expira e não é permitida para conta desativada ou removida. Ela não refaz grants retirados nem restaura credenciais. Remover a configuração para desligar as rotas não desliga o worker se houver contas anteriormente gerenciadas.

## Evidência e limites

- SQLite e PostgreSQL efêmero: a migration 49, escopo dos bearers, identidades e grupos incrementais, grants por origem, falha explícita, expiração sem snapshot, reconciliação, exceção auditada e revogação persistente foram exercitados com dados sintéticos.
- O router real exercitou PKCE/RS256 com um emissor OIDC sintético, `sub` desconhecido, nonce incorreto, login antes do primeiro snapshot, desativação com sessão vigente e acesso do administrador local. O script percorreu API Authentik sintética → TLS → reconciliador → registry/SQLite, inclusive 503 e recuperação com `active:false`. A forma do PATCH e os campos usados pelo reconciliador foram conferidos no código da imagem Authentik 2026.8.3.
- A coleta pela API faz duas leituras concordantes; não há snapshot transacional do Authentik ou sequência causal nos eventos SCIM. A administração SCIM é via API, sem painel próprio.

### Ensaio local com Authentik real — 2026-12-05 UTC

Fixture descartável do [spike](spikes/authentik-oidc-scim.md), com Authentik **2026.8.3**, PostgreSQL **18.6** e Valkey **9.0.3** fixados por digest. O provider apontou para o registry com SQLite e migration 49, em Docker rootless com rede interna, sem portas publicadas. O trânsito HTTPS teve verificação de certificado por CA local nos dois sentidos. O ensaio invocou os comandos reais do registry por um wrapper de teste na árvore de trabalho baseada em `e15532d76cd8c95f3a64619527d461341c8d2d85`. O wrapper exercitou configuração, proxy confiável, armazenamento, worker e rotas de `serve`; o sandbox do executável não fez parte deste ensaio.

| Cenário | Resultado observado |
| --- | --- |
| Provisionamento | Authentik recebeu `201` em `POST /scim/v2/Users` e `/Groups` e `200` nos `PATCH` de associação. A conta ativa apareceu no registry em **0,947 s** e seu `externalId` coincidiu com `uid` do Authentik. |
| Login e reconciliação | Cliente confidencial, discovery RS256 e Authorization Code + PKCE S256. O callback retornou `401` antes do primeiro snapshot. O reconciliador consultou a API real do Authentik e o registry aceitou `PUT /api/v1/scim/reconciliation` com `204`. Depois, o callback retornou `200`, e `/api/v1/auth/session` identificou a conta com o mesmo ID interno retornado por SCIM. |
| Remoção seletiva | A associação A sumiu do SCIM em **1,340 s**; a associação B e a sessão permaneceram. Em outro cenário, o manifesto privado retornou `403` antes do mapeamento, `200` com o grant SCIM e `403` em **0,776 s** após a remoção no Authentik. O grant do segundo repositório e as sessões do leitor e do administrador local permaneceram válidos. |
| Desativação | Authentik enviou `PUT /scim/v2/Users/{id}` com `active:false`; a sessão existente ainda retornou `200` em **1,198 s** e retornou `401` em **1,401 s**. Após reativação, a sessão antiga continuou inválida e um novo login funcionou. |
| Exclusão | Authentik recebeu `204` em `DELETE /scim/v2/Users/{id}`. O recurso deixou de aparecer no SCIM e a sessão emitida após reativação retornou `401` em **2,468 s**. |
| Escopo de grupos | A política da aplicação abrangia dois grupos, mas o Authentik provisionou cinco antes de configurar `group_filters`. Com o filtro explícito, após reconciliação e nova sincronização completa, o registry retornou exatamente os dois grupos esperados. |

Tempos monotônicos medidos do início da operação no Authentik até a primeira resposta correspondente do registry, com sondagem a cada 200 ms mais o tempo da requisição. São amostras locais; não medem p95, carência por indisponibilidade nem revogação de tokens ou links assinados.

Falhas do ensaio registradas: `503` durante a inicialização do Authentik; o primeiro endereço canônico não era um domínio válido para passkeys e a porta TLS escolhida já estava ocupada na fixture; a primeira cadeia TLS foi rejeitada por extensões ausentes. A primeira sonda de login confirmou `200`, mas falhou ao esperar `login_name`, que é um atributo de credencial local. A sonda foi corrigida para comparar `user_id` ao `id` do recurso SCIM. Os cenários concluídos não exigiram alteração no código do produto.
