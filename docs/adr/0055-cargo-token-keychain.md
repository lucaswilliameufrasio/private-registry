# ADR 0055 — Tokens do Cargo no cofre do sistema

- **Status:** Implementado; provado com GNOME Keyring, não com macOS, Windows ou KWallet
- **Data:** 2026-12-25

## Contexto

O `registryctl` atende o Cargo como credential provider lendo os tokens de arquivos `0600`, em texto puro. Backups do home e outros programas do mesmo usuário alcançam esses arquivos.

## Decisão

- `-keychain` no `credential-alias` troca os arquivos pelo cofre do sistema: Secret Service no Linux, Keychain no macOS e Credential Manager no Windows, pela biblioteca `github.com/zalando/go-keyring`. É opcional, não se mistura com arquivos de token e nunca recorre a eles se o cofre falhar.
- `cargo login` guarda o token. O prefixo decide o uso: `prp_` serve à leitura e `prcw_` a publicação, yank e unyank. Qualquer outro token é recusado.
- `cargo logout` apaga as duas entradas locais daquele índice. **Não revoga** os tokens no registry.
- Só a ausência confirmada responde `not-found`, que deixa o Cargo tentar outro provider. Cofre trancado ou indisponível é erro, sem detalhes do sistema.
- Arquivos continuam suportados, porque CI e servidores costumam não ter cofre.

## Alternativas

Um binário separado com processo auxiliar foi prototipado e descartado: duplicava o protocolo que o `registryctl` já implementa.

## Limites

- Num terminal, o Cargo 1.99.0 não pede o token a providers externos; ele precisa chegar pela entrada padrão.
- Com o cofre destrancado, outros programas do mesmo usuário podem conseguir ler as entradas, conforme a política do sistema.
- Um pedido de desbloqueio do sistema deixa o Cargo esperando a resposta.

## Evidência

Ensaio manual em contêiner Debian com GNOME Keyring e Cargo 1.99.0: login dos dois tokens, leitura do índice, yank com o token de escrita, recusa de token de outro serviço, nenhuma ocorrência dos tokens em texto puro no home e logout. Os testes automatizados usam um cofre simulado. As compilações para macOS arm64 e Windows amd64 passam, sem execução.
