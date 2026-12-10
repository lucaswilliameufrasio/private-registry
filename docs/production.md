# Uso em produção

**Resumo: não use em produção ainda.** O Private Registry está em desenvolvimento, antes da 1.0. Não há versão publicada, o schema e a API mudam entre commits sem aviso, e nenhum canal de correções de segurança está garantido. Serve para avaliação e para um piloto com pacotes que você consegue reconstruir de outra fonte.

Esta página diz o que foi comprovado, o que não foi e o que fazer se você decidir rodar um piloto mesmo assim. O passo a passo de instalação está em [usable-delivery.md](usable-delivery.md).

## O que foi comprovado

As evidências abaixo vêm de ensaios locais em diferentes revisões de desenvolvimento. A validação integral de um candidato deve ser repetida no checkout daquele candidato (`make verify-release`).

- **Clientes reais contra o `serve`:** `cargo`, `npm`, `dart pub`, `go` e ORAS publicando e baixando pacotes, com storage em disco e em S3 compatível (Floci).
- **Bancos:** SQLite e PostgreSQL reais, incluindo migrações, backups cifrados, verificação e restauração.
- **Autenticação:** senha, TOTP, passkeys (Chromium com autenticador virtual), sessões, CSRF, limites de tentativa, recuperação de conta e convites.
- **Interface web:** percorrida num Chromium real, do login com TOTP até o "esqueci minha senha" por e-mail (Mailpit).
- **arm64:** testes executados sob emulação QEMU.

## O que não foi comprovado

- **Serviços externos reais:**
  - Cloudflare R2, Backblaze B2 e AWS S3;
  - login real no Muira;
  - OIDC real do GitHub Actions;
  - envio real por Sabiá, Resend e MillionSend.

  Os testes locais exercitam os protocolos com fixtures. Em particular, o Floci 2.1.0 aceitou uma exclusão com ETag incorreto e falhou no [teste das condições exigidas para a trava de backup](../scripts/check-s3-conditions.sh). Antes de usar a retenção, valide essas condições no bucket de teste do provedor escolhido.
- **OCI:** Docker rootless fez push e pull de uma imagem sintética de uma camada. Um containerd 2.4.2 independente recusou acesso anônimo e conferiu os bytes de um manifest Docker schema 2 e de sua configuração. Desempacotamento e execução pelo containerd, Buildx e imagens multiplataforma continuam sem qualificação.
- **Outros navegadores e autenticadores:** Safari, Firefox e chaves físicas para passkeys.
- **Hardware arm64 real.** A replicação do SQLite não roda em arm64.
- **Uma instância ativa.** Além da trava local, `serve` com PostgreSQL mantém uma conexão dedicada com trava de sessão no banco. Outra instância usando o mesmo banco é recusada antes de abrir a porta HTTP. Reserve uma conexão além do pool e use conexão direta ou um pooler com afinidade de sessão. Se não conseguir confirmar a trava, o servidor encerra. A detecção é periódica; isso não oferece alta disponibilidade nem exclusão instantânea durante uma partição de rede.
- **Desempenho:** nas [medições locais de npm](capacity.md), três rodadas com dois publicadores, dois leitores e backup para S3 simulado completaram 600 publicações e 4.346 leituras sem erros após a correção do limitador de autenticação. O ensaio não determina o teto de capacidade de produção.
- **Segurança:** não houve auditoria externa nem teste de intrusão. O modelo de ameaças em [threat-model.md](threat-model.md) é um rascunho.

## O que falta para a 1.0

- **Hex:** o [adapter opt-in](hex.md) foi exercitado com SQLite e PostgreSQL 18.6. Após remover a origem, o ensaio restaurou o banco e três tarballs do Floci; o Mix com Hex 2.5.1 e cache vazio consumiu os pacotes aprovados usando a chave fixada antes da perda. O ensaio não cobriu S3 real nem a troca de DNS.
- **Identidade:** no [ensaio local com Authentik 2026.8.3](authentik-scim.md), o login OIDC passou após a primeira reconciliação. Remover um grupo retirou apenas a leitura correspondente (`403` em 0,776 s); desativar a conta invalidou a sessão existente (`401` em 1,401 s). São observações de uma execução. O ensaio com o provedor real não cobriu a carência por indisponibilidade nem o sandbox do executável.
- **Rede:** a [política de saída do processo e seus filhos](egress-sandbox.md) requer namespaces Linux. O caminho com provedores externos ainda não foi qualificado.
- **Versionamento:** há [preparação de candidato local](../release/LOCAL.md), notas e [política de atualização](../release/UPDATE-POLICY.md). A assinatura com chave efêmera do ensaio não constitui uma release pública; falta estabelecer a distribuição e a chave de confiança do projeto.
- **Validação:** testes contra os provedores reais listados acima e numa matriz de plataformas.

O acompanhamento está em [roadmap.md](roadmap.md).

## Se for rodar um piloto

1. **Isole a rede.** Prefira deixar o registry atrás de VPN ou de uma lista de IPs permitidos, não aberto para a internet.
2. **Proxy TLS.** Termine o TLS num proxy reverso e informe o IP dele em `REGISTRY_TRUSTED_PROXIES`. Use uma origem separada para downloads em `REGISTRY_ASSET_ORIGIN`.
3. **Chave mestra.** Guarde uma cópia offline do arquivo de `REGISTRY_MASTER_KEY_FILE`, separada dos backups. Sem ela, os segredos de TOTP e os e-mails na fila não podem ser abertos, e um backup restaurado não fica utilizável.
4. **Backups.**
   - Agende `registry backup` e, em outro host, `registry verify-backup --identity /caminho/para/identidade.age` (a CLI exige a identidade; o host verificador também precisa das mesmas variáveis `REGISTRY_BACKUP_S3_*`).
   - Faça uma restauração de teste num diretório vazio antes de confiar neles.
   - Guarde a identidade `age` fora do servidor.
5. **Atualizações.** As migrações só avançam e não têm volta. Antes de atualizar o binário:
   - pare o `serve` e confirme que as publicações em andamento terminaram;
   - faça e verifique o backup final com o serviço parado;
   - rode `registry migrate`;
   - suba de novo.

   Fixe o commit que está rodando.
6. **Monitoramento.**
   - `GET /livez` e `GET /readyz` para o processo.
   - Com sessão de administrador: `GET /api/v1/admin/replication` (campo `health`) e `GET /api/v1/admin/email` (`ok`, `failing` ou `stalled`).
7. **Fonte de verdade fora do registry.** Mantenha os pacotes reconstruíveis a partir do código e do CI. Uma perda do registry não pode ser a perda dos pacotes.
8. **Contas.** Mantenha pelo menos dois administradores com segundo fator e códigos de recuperação guardados. `registry recover-admin` existe para quando nenhum consegue entrar.

## Segurança

Para reportar uma vulnerabilidade, veja [SECURITY.md](../SECURITY.md). Não abra issue pública.
