# Benchmarks locais de capacidade

`BenchmarkNPMCapacity` mede publicação npm nativa e leitura privada concorrente
no handler real do registry. Os cenários usam SQLite em WAL, com
`synchronous=FULL` e até quatro conexões, e objetos no filesystem local.
Cada amostra começa em diretórios temporários próprios, com credenciais de
teste e dados sintéticos. As requisições HTTP passam pelo handler em memória:
não há sockets, serviços externos nem configuração de operador.

**Reavaliação dos HTTP 503:** sob concorrência, o limitador de tentativas de
autenticação consultava o relógio antes de adquirir a trava e podia considerar
futura uma tentativa válida. A regressão `TestPersonalTokenAttemptSamplesTimeAfterWaiting`
reproduziu essa ordem. Depois da correção, em três rodadas com schema 49,
dois publicadores, dois leitores e backup concorrente, não houve erros em
600 publicações e 4.346 leituras. Destas, 31 leituras se sobrepuseram ao
backup. A causa dos dois 503 da medição original não foi registrada.

## Reproduzir

Na raiz do projeto, em Linux, com o toolchain do `go.mod` e as dependências
já disponíveis no cache:

```sh
GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOTELEMETRY=off GOMAXPROCS=2 \
  go test -p=1 -timeout=2m ./internal/server -run '^$' \
  -bench '^BenchmarkNPMCapacity$' -benchtime=100x -count=3
```

Use `-benchtime=Nx` para fixar o número de publicações por publicador
(`N ≤ 200`). Para uma execução curta, use `-benchtime=2x -count=1`; com tão
poucas operações, pode haver pouca ou nenhuma sobreposição com o backup.

## Carga e interpretação

- **1p–1r / 2p–2r:** um ou dois publicadores e o mesmo número de leitores.
  Cada publicador envia `N` pacotes novos, com nomes distintos, anexos npm e
  tag `latest`. Cada anexo contém um payload determinístico de 64 KiB,
  além do manifesto e do empacotamento.
- **Leitura:** cada leitor percorre 32 pacotes pré-publicados e aquecidos,
  com payload de 256 KiB. Uma operação busca os metadados, segue o URL
  retornado e compara todo o tarball com o original. Cada trabalhador aguarda
  a resposta antes de iniciar a próxima operação. Quando o último publicador
  termina, os leitores concluem a leitura em andamento e param.
- **Backup:** um trabalhador parte do mesmo sinal de início. Ele executa
  `fullbackup.Run` com o lock compartilhado da origem, snapshot on-line do
  SQLite, inventário, criptografia age, upload, manifesto e retenção. O
  destino começa vazio em cada amostra e simula S3 em memória pela interface
  HTTP do SDK. `backup_ms` inclui o lock até a liberação; `backup_db_B` é o
  tamanho do snapshot antes da criptografia.
- **Métricas:** `publish/s` e `read/s` contam operações completas com sucesso
  por segundo da janela inteira de carga, incluindo a última leitura em
  andamento. `*_n` conta sucessos; `*_errors` conta respostas HTTP
  inesperadas, com contagem adicional por status. Os percentis são das
  operações bem-sucedidas (posto mais próximo, arredondado para cima).
  `*_during_n` e `*_during_p*_ms` incluem só sucessos inteiramente dentro do
  backup; `*_overlap_n` e `*_overlap_errors` incluem qualquer interseção,
  inclusive operações que terminaram depois do backup. Uma falha no backup,
  divergência de conteúdo ou publicação bem-sucedida que não possa ser lida
  na verificação posterior invalida a amostra.

## Medição local

Base `e15532d76cd8c95f3a64619527d461341c8d2d85`, com as correções locais
de backup e manutenção presentes no checkout. Go 1.27.3, Linux/amd64,
`GOMAXPROCS=2`. Comando acima: três amostras por cenário. Cada taxa e cada
percentil na tabela é a mediana do respectivo indicador das três amostras;
os colchetes mostram o mínimo e o máximo observados para a taxa.

| Cenário | Publicações/s [mín.–máx.] | Publicação p50 / p95 / p99 (ms) | Leituras/s [mín.–máx.] | Leitura p50 / p95 / p99 (ms) | Erros nas 3 amostras |
| --- | ---: | ---: | ---: | ---: | --- |
| 1p–1r, sem backup | 134 [87–216] | 2,53 / 6,72 / 81,7 | 553 [363–753] | 1,01 / 1,50 / 5,58 | 0 |
| 1p–1r, com backup | 119 [57–358] | 2,53 / 21,3 / 84,9 | 630 [25–820] | 1,00 / 2,44 / 20,0 | 0 |
| 2p–2r, sem backup | 103 [62–136] | 2,70 / 81,3 / 235 | 687 [580–809] | 0,99 / 4,46 / 54,7 | 0 |
| 2p–2r, com backup | 75 [67–95] | 3,45 / 92,8 / 335 | 519 [433–554] | 1,24 / 4,62 / 54,7 | 2 leituras HTTP 503 em 3.935 tentativas |

As 1.800 publicações do conjunto final tiveram sucesso e foram verificadas
por leitura após a janela medida. Das duas leituras HTTP 503, uma interceptou
a janela do backup e a outra ocorreu fora dela. Na rodada preliminar com
`100x` também houve uma publicação HTTP 503 em 1p–1r com backup. Essa
rodada ainda não registrava a sobreposição das falhas e ficou fora da tabela.

| Cenário | Duração do backup (ms), mín.–máx. | Objetos enviados por amostra | Sucessos inteiramente durante o backup, por amostra | p95 apenas durante o backup (ms), mín.–máx. |
| --- | ---: | ---: | --- | --- |
| 1p–1r | 33,9–35,2 | 32 | 3–10 publicações; 2–17 leituras | publicação 7,4–28,8; leitura 1,2–2,1 |
| 2p–2r | 40,1–49,8 | 33–34 | 5–11 publicações; 1–11 leituras | publicação 13,6–29,7; leitura 20,7–37,3 |

O snapshot teve cerca de 1,2 MiB. A contagem de objetos pode incluir
publicações confirmadas antes do snapshot. Como o backup ocupa só parte da
janela, as taxas da primeira tabela misturam operações com e sem
sobreposição. Na janela curta, o p95 frequentemente é o maior valor
observado. As taxas variaram bastante entre amostras, especialmente com
1p–1r. Os resultados demonstram a sobreposição e registram os erros
observados; são insuficientes para atribuir os 503 ao backup ou fixar um
teto de capacidade.

O ensaio cobre somente npm, SQLite e filesystem local. Não mede servidor
HTTP/TLS em rede, Postgres, S3 real, pressão de chegada em taxa fixa,
retenção com histórico, restore ou outros tamanhos de catálogo.
