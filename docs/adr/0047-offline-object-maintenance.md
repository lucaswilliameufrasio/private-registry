# ADR 0047 — Manutenção offline de objetos: migração e coleta física

- **Status:** Implementado
- **Data:** 2026-11-12

## Contexto

Trocar o storage de filesystem para S3 deixava os objetos antigos ilegíveis, e nada apagava objetos sem referência: a coleta de blobs OCI e a expiração de uploads só removem linhas, porque o object store não participa das transações e a deduplicação por workspace compartilha objetos entre formatos. Apagar com o servidor no ar exigiria leases ou pins para não correr com um upload que está prestes a referenciar o mesmo digest.

## Decisão

Fazer as duas operações **offline**, com o servidor parado, em vez de introduzir leases agora.

- **Lock de instância.** O `serve` segura um `flock` exclusivo em `<data>/registry.instance.lock`. Os comandos abaixo tentam o mesmo lock. No PostgreSQL, também disputam a trava de instância do banco, inclusive entre hosts com diretórios de dados distintos.
- **`registry migrate-objects`.** Com `REGISTRY_STORAGE_DRIVER=s3` configurado, copia todos os objetos de `<data>/object-store` para o bucket, verificando o SHA-256 na leitura e na escrita, e para no primeiro objeto corrompido. Pode ser repetido. Não apaga a cópia local: remova `<data>/object-store` depois de conferir.
- **`registry collect-objects [--apply]`.** Lê as referências de objetos numa transação de leitura e lista o storage configurado. Sem `--apply` só informa; com `--apply` apaga objetos sem referência e com mais de 24 h. Preserva inclusive referências de uploads expirados e revisões rejeitadas. Recusa rodar se o schema não corresponder ao binário.
- **Reserva persistente no PostgreSQL (migration 50).** `serve` reserva antes de iniciar HTTP e workers. A coleta destrutiva reserva antes de ler as referências; uma restrição do banco permite só uma reserva ativa. Uma sessão perdida não libera a reserva. O servidor só a encerra após drenar; a coleta só a encerra após sucesso. Uma exclusão S3 sem resposta conclusiva não é repetida automaticamente. A trava de sessão continua sendo usada para detecção e cancelamento.
- **Reserva local no SQLite com S3.** Sob o `flock` e a trava de origem, `collect-objects --apply` grava o `run_id` em `<data>/registry.object-maintenance.run` imediatamente antes do primeiro `DELETE`, com `fsync` do arquivo e do diretório. Uma falha de leitura ou listagem anterior ao primeiro `DELETE` não cria reserva. Uma exclusão inconclusiva interrompe a coleta e conserva a reserva; `serve`, `collect-objects` (inclusive sem `--apply`) e `migrate-objects` ficam bloqueados enquanto ela existir, mesmo se a configuração de storage mudar. A coleta bem-sucedida remove a reserva ainda sob as travas.

Fluxo recomendado: a coleta horária do OCI e as expirações liberam as linhas; periodicamente, numa janela de manutenção, `collect-objects`, depois `collect-objects --apply`.

### Retomada após uma interrupção

Antes de aplicar a migration 50 no PostgreSQL ou atualizar a instalação SQLite com S3, pare os processos das versões antigas; eles não respeitam a reserva.

1. Identifique o `run_id` nos logs ou o ID indicado na recusa de `serve`/`collect-objects --apply`.
2. Impeça o reinício do processo anterior e confirme que ele parou em seu host. Para uma coleta interrompida, confirme também com o backend de storage que nenhuma exclusão ainda pode ser aplicada. Cancelamento local, timeout ou ausência da trava não confirmam isso. Se houver incerteza, mantenha a reserva.
3. Use o [launcher do sandbox](../egress-sandbox.md) com a configuração e o diretório de dados da instalação. No PostgreSQL, autorize o acesso ao banco na política de saída e execute `registry_connected recover-object-maintenance --confirm-stopped RUN_ID`. No SQLite, a confirmação é local: execute `registry_offline recover-object-maintenance --confirm-stopped RUN_ID`. O comando exige as travas livres e o ID exato. Registre a verificação de parada no histórico do incidente. No PostgreSQL, `registry_object_operation_runs` também registra operação, início, fim e desfecho (`completed` ou `operator-released`).
4. Para retomar a coleta no S3, execute `registry_connected collect-objects --apply` com acesso ao storage e, no PostgreSQL, ao banco. A coleta relê as referências e lista o storage do início. Para voltar a publicar, inicie `serve` pelo supervisor com o launcher e o encaminhamento de porta descritos no [guia do sandbox](../egress-sandbox.md#execução-conectada-rootlesskit).

## Limites

Exige parada do serviço. Uma instalação grande lista todo o bucket e carrega o conjunto de referências em memória. Banco e storage são uma unidade operacional: a reserva não coordena bancos distintos ligados ao mesmo bucket nem sobrevive à perda de WAL em failover assíncrono ou restauração de um ponto anterior. O backup portátil preserva o schema da reserva, mas não o journal de processos da origem; restaure em banco e storage isolados. Preserve os logs para auditoria.

No SQLite, todos os comandos da instalação devem compartilhar o mesmo diretório de dados, provisionado em disco persistente com suporte a `flock` e `fsync`. Perder ou trocar esse diretório também perde a barreira local. Confirme que as exclusões remotas terminaram antes de retomar em outro diretório ou restaurar sobre o mesmo storage. O arquivo local registra apenas a reserva ativa; o histórico fica nos logs.

## Evidência

`internal/objectmaint` em SQLite e PostgreSQL (dry run, remoção só do órfão antigo, preservação do referenciado e do recente, carência mínima, recusa de schema desconhecido, cópia verificada, repetível e interrompida por objeto adulterado) e lock exclusivo; `cmd/registry` com publicação npm em filesystem, `migrate-objects` duas vezes, remoção da cópia local, `serve` em S3 entregando o tarball com a integridade original e `collect-objects` recusado com o servidor no ar. Três repetições com race.
