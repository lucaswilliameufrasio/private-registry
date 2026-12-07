# Puxiri

**Registry privado de pacotes e artefatos que roda na infraestrutura da sua equipe.**

O Puxiri serve para publicar, encontrar e instalar bibliotecas internas, imagens de contêiner e arquivos de build num só lugar. Se hoje cada linguagem usa um registry diferente ou os builds circulam por links soltos, a equipe ganha um endereço para encontrar o artefato e instruções para configurar o cliente. Workspaces organizam os projetos, permissões por repositório definem quem pode ler ou publicar, e contas de serviço dão ao CI acesso próprio.

Distribuído como um binário Go com interface web embutida, o Puxiri atende Cargo, npm, Pub (Dart/Flutter), OCI, módulos Go e artefatos genéricos, além de oferecer um [adaptador Hex opcional](docs/hex.md). Usa SQLite ou PostgreSQL para metadados e guarda o conteúdo em disco ou em storage compatível com S3.

**Estado: experimental, antes da 1.0.** Use em piloto com pacotes reconstruíveis. A [matriz de produção](docs/production.md) distingue jornadas verificadas localmente, integrações não qualificadas e limitações operacionais.

## Por que Puxiri?

[Puxiri](https://michaelis.uol.com.br/palavra/BVPwy/puxiri/) é uma palavra de origem tupi e variante de [puxuri](https://dicionario.priberam.org/puxuri), nome de uma árvore amazônica. A semente inspira o nome: um pacote publicado uma vez pode servir de base para vários projetos da equipe.

## A interface

Cada repositório mostra as instruções para configurar o cliente, junto do formato e da visibilidade. No exemplo abaixo, a equipe pode copiar a configuração `.npmrc` diretamente da tela.

![Repositório npm em tema claro, com instruções de instalação e botão para copiar a configuração](docs/screenshots/repositorio-claro.png)

Na administração, políticas de visibilidade e cadastro ficam separadas de operações como recuperação de conta e monitoramento de e-mail.

![Administração em tema escuro, com painéis de visibilidade, cadastro, e-mail e recuperação de conta](docs/screenshots/administracao-escuro.png)

Mais capturas: [login em tema claro](docs/screenshots/login-claro.png) · [repositório em tema escuro](docs/screenshots/repositorio-escuro.png) · [repositório no celular](docs/screenshots/repositorio-escuro-mobile.png) · [antes e depois do tema escuro](docs/screenshots/tema-escuro-antes-depois.png).

As capturas usam dados fictícios. O comparativo do tema escuro mostra a interface anterior à adoção do nome Puxiri.

## Como começar

| Quero… | Onde começar |
| --- | --- |
| Instalar, configurar login e publicar o primeiro pacote | [Guia de operação](docs/usable-delivery.md#subindo-uma-instância) e [instruções por formato](docs/usable-delivery.md#usando-cada-formato) |
| Publicar pacotes Hex e consumi-los com Mix ou Rebar3 | [Configuração do adapter opt-in, revisão e rotação da chave do índice](docs/hex.md) |
| Sincronizar usuários e grupos do Authentik | [Configuração de OIDC e SCIM, reconciliação e revogação](docs/authentik-scim.md) |
| Atualizar sem perder os pacotes | [Procedimento para piloto](docs/production.md#se-for-rodar-um-piloto): pare o servidor, faça e verifique o backup final, execute `registry migrate` e reinicie. |
| Preparar ou validar um candidato | [Build local, assinatura e ensaio de rollback](release/LOCAL.md) e [política de atualização](release/UPDATE-POLICY.md) |
| Estimar carga para um piloto | [Benchmark npm e limites da medição](docs/capacity.md) |
| Recuperar a instalação depois de perder o host | [Backup e restauração](docs/usable-delivery.md#backups); preserve a chave mestra separadamente. |
| Saber o que falta | [Escopo da v1](docs/development-plan.md), [roadmap](docs/roadmap.md) e [limites da entrega](docs/usable-delivery.md#o-que-esta-entrega-não-cobre) |
| Entender uma decisão ou um experimento | [ADRs](docs/adr), [spikes](docs/spikes) e [histórico de desenvolvimento](DEVELOPMENT-HISTORY.md) |
| Reportar problema de segurança | [Canal de reporte](SECURITY.md) |

## Desenvolvimento

Use o toolchain indicado em [`go.mod`](go.mod). O [`Makefile`](Makefile) define as ferramentas e fixtures dos testes locais. `make verify` executa build, formatação, análise estática, testes unitários, integrações repetidas e race detector. Para os contratos de protocolo, prepare também os clientes nativos indicados nas fixtures; o build isolado não valida essas integrações.

Licença [Apache 2.0](LICENSE).

Para validar um candidato a release, rode `make verify-release` em um checkout limpo com as fixtures locais, Docker rootless local e `BROWSER_TEST_CHROMIUM` apontando para o executável do Chromium. Guarde a saída fora do checkout. O comando registra o SHA e exige as jornadas do navegador e Docker; compatibilidade com provedores reais e hardware físico precisa de evidência separada.
