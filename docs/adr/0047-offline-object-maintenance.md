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
- **Reserva persistente no PostgreSQL (migration 50).** `serve` reserva antes de iniciar HTTP e workers. A coleta destrutiva reserva antes de ler as referências; uma restrição do banco permite só uma reserva ativa. Uma sessão perdida não libera a reserva. O servidor só a encerra após drenar; a coleta só a encerra após sucesso. Uma exclusão S3 sem resposta conclusiva não é repetida automaticamente. A trava de sessão continua sendo usada para detecção e cancelamento. SQLite mantém o `flock`.

Fluxo recomendado: a coleta horária do OCI e as expirações liberam as linhas; periodicamente, numa janela de manutenção, `collect-objects`, depois `collect-objects --apply`.

### Retomada no PostgreSQL

Antes de aplicar a migration 50, pare em todos os hosts os processos das versões antigas; eles não respeitam a reserva.

1. Identifique o `run_id` nos logs ou o ID indicado na recusa de `serve`/`collect-objects --apply`.
2. Impeça o reinício do processo anterior e confirme que ele parou em seu host. Para uma coleta interrompida, confirme também com o backend de storage que nenhuma exclusão ainda pode ser aplicada. Cancelamento local, timeout ou ausência da trava no PostgreSQL não confirmam isso. Se houver incerteza, mantenha a reserva.
3. Com a configuração da mesma instalação, execute `registry recover-object-maintenance --confirm-stopped RUN_ID`. O comando exige as travas livres e o ID exato. `registry_object_operation_runs` registra operação, início, fim e desfecho (`completed` ou `operator-released`); registre a verificação de parada no histórico do incidente.
4. Para retomar a coleta, execute novamente `registry collect-objects --apply`. Ela lê as referências e lista o storage do início com um novo ID. Para voltar a publicar, inicie `registry serve`.

## Limites

Exige parada do serviço. Uma instalação grande lista todo o bucket e carrega o conjunto de referências em memória. Banco e storage são uma unidade operacional: a reserva não coordena bancos distintos ligados ao mesmo bucket nem sobrevive à perda de WAL em failover assíncrono ou restauração de um ponto anterior. O backup portátil preserva o schema da reserva, mas não o journal de processos da origem; restaure em banco e storage isolados. Preserve os logs para auditoria.

## Evidência

`internal/objectmaint` em SQLite e PostgreSQL (dry run, remoção só do órfão antigo, preservação do referenciado e do recente, carência mínima, recusa de schema desconhecido, cópia verificada, repetível e interrompida por objeto adulterado) e lock exclusivo; `cmd/registry` com publicação npm em filesystem, `migrate-objects` duas vezes, remoção da cópia local, `serve` em S3 entregando o tarball com a integridade original e `collect-objects` recusado com o servidor no ar. Três repetições com race.
