# 0.1.0-rc.1

Candidato local para avaliação da preparação de releases do Private Registry.
O pacote contém `registry` e `registryctl` para Linux amd64/arm64, imagem OCI
para as mesmas plataformas, launcher Linux, SBOM CycloneDX e manifesto SHA-256 assinado.
O `build.json` identifica o commit base e a cópia dos arquivos de build.

- **Compatibilidade:** pré-1.0; ainda não há matriz de versões suportadas.
  Referência de upgrade SQLite: `e15532d`, schema 47, para o schema 51.
- **Sandbox obrigatória:** `registry` exige namespace de rede dedicado
  e `nft`, inclusive para `migrate`. A imagem inclui o runtime Alpine com
  nftables; use o perfil rootless descrito em `LOCAL.md`. Para instalar
  o binário diretamente, use o launcher assinado e as ferramentas do host.
- **Atualização:** execute `registry migrate` com o serviço parado, após
  verificar um backup que possa ser restaurado. Consulte `UPDATE-POLICY.md`.
- **Rollback:** reinicie a versão anterior sobre a instalação restaurada do
  ponto pré-upgrade. Escritas posteriores a esse ponto não estão no backup.
- **Escopo:** avaliação local. Não estabelece suporte de produção, publicação
  de imagens nem compatibilidade de downgrade.
