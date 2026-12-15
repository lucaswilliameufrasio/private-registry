# Sistema visual — Puxiri

## Catálogo de custódia

O Puxiri é um catálogo de pacotes e artefatos para equipes pequenas. Quem chega precisa identificar a instalação e entrar. Quem volta precisa saber **em qual workspace ou repositório está**, achar o comando do cliente e distinguir configuração de acesso, revisão ou manutenção.

A interface usa o repertório visual de um inventário: uma barra grafite com um pacote em traço, superfícies neutras com divisórias finas e etiquetas monoespaçadas para formatos e identificadores. O índigo identifica ações e seleção. A ilustração de pacotes fica na entrada; as etiquetas nas páginas internas identificam o objeto que está sendo operado.

O estado anterior tinha uma navegação superior que quebrava junto à marca em 390 px, sem uma indicação clara da área ativa. O exemplo `.npmrc` colapsava duas linhas em uma e deixava o usuário selecionar texto manualmente. A administração mostrava todas as seções com o mesmo peso visual e expunha `closed` como texto.

### Composição escolhida

Dois protótipos renderizados em 1280 px usaram o mesmo repositório npm sintético. A faixa superior com metadados empilhados deu mais largura ao código, mas deixou a identificação abaixo da dobra. A navegação lateral com identificação à direita manteve o nome, o comando e a visibilidade no primeiro quadro. A segunda foi escolhida, com a identificação empilhada quando a área útil diminui. A faixa superior volta no celular, sem ocupar uma coluna do conteúdo.

Padrões consultados em dezembro de 2026: [GitHub Packages — Viewing packages](https://docs.github.com/en/packages/learn-github-packages/viewing-packages), pela associação da identidade do pacote a instruções de instalação; [Harbor — Pulling and Pushing Images](https://goharbor.io/docs/2.14.0/working-with-projects/working-with-images/pulling-pushing-images/), pelo comando dependente do contexto do repositório; [WCAG 2.2](https://www.w3.org/TR/WCAG22/), para contraste, foco e tamanho dos alvos. GitHub e Harbor foram referências de estrutura e tarefa pela documentação pública. Cores, símbolos e composição são próprios.

### Revisão da paleta

O verde e o marfim foram descartados após revisão visual. No login e no mesmo repositório npm, com dados idênticos, comparamos grafite/índigo e carvão/terracota. Adotamos grafite e índigo: as superfícies ficam mais neutras, e o destaque de um botão comum tem matiz distinto dos avisos âmbar e das ações destrutivas em vermelho.

O claro foi mantido após aprovação. Para o escuro, comparamos um tratamento próximo do preto com superfícies em ardósia no repositório e na administração. A ardósia separa melhor as folhas de trabalho da barra de navegação e dos comandos. Botões primários usam índigo mais profundo; links usam índigo claro para leitura.

## Fundamentos

Os valores estão em [`app.css`](../internal/webui/static/app.css). O tema acompanha a preferência do sistema, sem carregar fontes ou recursos de terceiros.

| Papel | Claro | Escuro |
| --- | --- | --- |
| Canvas / superfície / área rebaixada | `#f2f3f6` / `#ffffff` / `#e9ebf1` | `#24262c` / `#2e3038` / `#383b45` |
| Texto / secundário | `#1c202b` / `#4d5466` | `#eceef4` / `#bec2ce` |
| Divisória / contorno de campo / fundo de campo | `#d6d9e3` / `#747b8c` / `#ffffff` | `#515561` / `#868b9a` / `#25272e` |
| Link / seleção | `#3e43b7` / `#e3e5ff` | `#acb6ff` / `#383c57` |
| Botão primário: fundo / contorno / hover / texto | `#3e43b7` / `#3e43b7` / `#303595` / `#ffffff` | `#4b50bf` / `#8b8fe8` / `#555bd5` / `#ffffff` |
| Foco no conteúdo | `#5234a0` | `#c1c7fc` |
| Erro / superfície de erro | `#9c332c` / `#fae8e2` | `#ffb4a8` / `#48302a` |
| Atenção / superfície de atenção | `#82501c` / `#f5e9d4` | `#f5ce95` / `#443425` |
| Barra / seleção na barra / divisória na barra | `#1d2029` / `#32374a` / `#61677c` | `#191b21` / `#2a2d38` / `#5a5e6b` |
| Fundo de comandos | `#1d2029` | `#202229` |
| Texto na barra / secundário / etiqueta e foco / aviso | `#f5f6fa` / `#c5cad8` / `#bdc3ff` / `#ffd28e` | `#eff0f5` / `#c2c6d1` / `#b7bfff` / `#ffd28e` |

Contraste calculado (claro / escuro): texto principal sobre superfície **16,27 / 11,34**; secundário sobre superfície **7,57 / 7,39**, sobre área rebaixada **6,35 / 6,28**; links sobre superfície **7,80 / 6,82**; texto de ação **7,80 / 6,56**, no hover **10,15 / 5,46**; contorno de campo sobre superfície **4,24 / 3,87**; foco sobre superfície **8,91 / 8,05**; erro e atenção nas superfícies próprias **≥ 5,62**; texto e foco na barra, incluindo seleção, **≥ 6,97**. A divisória decorativa não delimita campos.

**Tipografia e escala.** `system-ui` para títulos, controles e leitura; `ui-monospace` para formatos, comandos e IDs. Título de página em 2–3,5 rem, título de seção em 1,1875 rem, corpo em 1 rem, elementos secundários em 0,875 rem e etiquetas em 0,75 rem. Texto contínuo até 68 caracteres por linha. Números em tabelas usam dígitos tabulares.

**Forma e adaptação.** Escala de espaçamento em múltiplos de 4 px, raio padrão de 6 px e profundidade por superfícies e divisórias. Sombra apenas para mensagens flutuantes. Alvos principais de 44 px; tabelas conservam semântica e permitem rolagem interna. Abaixo de 54 rem, a navegação vai para o topo; abaixo de 42 rem, a administração vira uma coluna. Sem animações obrigatórias.

**Voz.** Português direto, com os nomes dos formatos e comandos mantidos como o cliente espera. Estados operacionais têm rótulo; não dependem da cor. Não exibir métricas de exemplo, selos de segurança ou promessas de disponibilidade.

## Padrões e estados

| Superfície | Prioridade e layout | Estados a verificar |
| --- | --- | --- |
| Entrada, convite, recuperação e confirmação | Identidade na faixa externa; formulário único na área de leitura. Em telas estreitas, o formulário aparece logo após a marca. | Entrada inicial, métodos opcionais, erro de credencial, MFA, link inválido e confirmação. |
| Workspaces, repositórios e membros | Navegação de contexto, título do objeto, tabela para comparação, formulário em seção separada. | Vazio, um item, muitos, nome longo, acesso limitado, erro e paginação, onde existe. |
| Repositório | Nome e formato antes das abas. Em “Como usar”, instrução e cópia primeiro, visibilidade e ID em seguida. | Formato sem snippet, nome longo, modo estreito, escuro, cópia aceita/recusada. |
| Revisões, artefatos, tokens, acesso e CI | Abas preservam endereços; recebimentos e ações ficam junto da linha correspondente. Uma credencial nova usa bloco de destaque e sua instrução original de manuseio. | Pendente, decisão, expiração, erro, sem permissão, confirmação e histórico vazio. |
| Conta | Identidade, sessão, e-mail e passkeys em seções. | Sem passkey, uma ou várias, sessão recente, e-mail desligado/pendente/confirmado. |
| Administração | Políticas separadas da operação. Quotas e tarefas têm abas próprias, tabelas e confirmações existentes. | Sem acesso, serviço desligado, falha, quota configurada/ausente, fila vazia/ocupada. |

1. **Deve** existir um título principal da tarefa, separado da marca e das etiquetas.
2. **Deve** haver foco visível e seleção identificada em texto ou estado semântico, além da cor. Navegação, abas, botões e tabelas mantêm os elementos nativos.
3. **Deve** preservar linhas e caracteres dos exemplos de cliente. Quebra visual pode ocorrer; a cópia deve reproduzir o comando original.
4. **Deve** manter o nome da ação durante o envio, com o controle temporariamente desabilitado. Resultado, erro ou indisponibilidade devem ser expressos em texto.
5. **Não deve** dar aparência de painel operacional a dados decorativos. Distinguir instrução, alerta, inventário e operação pelo tipo de superfície.
6. **Não deve** expor valores de tokens, códigos MFA ou links de recuperação em capturas compartilhadas. Usar fixtures isoladas.

**Antes de entregar:** verificar o fluxo com o servidor real; conferir navegação por teclado, foco e texto de erro; abrir estados representativos em 390 px, tablet e desktop; verificar que os comandos copiados preservam quebras; revisar os temas claro e escuro; registrar lacunas de navegador ou tecnologia assistiva. O contraste dos tokens não substitui essa verificação.

**Histórico.** Dezembro de 2026: identidade e shell do catálogo introduzidos sobre a [interface web embutida (ADR 0052)](adr/0052-web-interface.md).
