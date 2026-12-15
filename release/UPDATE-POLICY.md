# Política de atualização do Private Registry

Até 1.0, os candidatos são para avaliação. Use SemVer: patch para correções
compatíveis, minor para funcionalidade compatível ou mudanças incompatíveis
pré-1.0 explicitadas nas notas, e sufixos como `-rc.1` para candidatos. Nesta
fase não há garantia de suporte a versões antigas, atualização automática
nem canal de correções com prazo definido.

Cada candidato deve informar nas notas: versão de origem ensaiada, versões
de schema afetadas, mudanças de configuração e API, pré-requisitos, janela
de indisponibilidade e caminho de reversão. Qualifique o par origem/destino
e os backends efetivamente usados; saltos de versão não ensaiados não são
considerados suportados.

1. Fixe a versão, os hashes do pacote e a chave pública Ed25519 confiável,
   obtida por um canal independente. Verifique a assinatura e todos os hashes
   antes de executar ou importar artefatos. A assinatura autentica os bytes
   do manifesto; a escolha da versão mínima aceita e a rotação/revogação de
   chaves são responsabilidade do operador.
2. Preserve o pacote anterior e faça backup verificável de banco, objetos e
   configuração. Preserve a chave mestra e a identidade de recuperação fora
   do backup. Ensaie a restauração em destino vazio com a versão anterior.
3. Interrompa escritas e pare o `serve`. Preserve um ponto de recuperação
   consistente. Execute `registry migrate` com o candidato e a configuração
    da instalação. Inicie cada comando num namespace de rede dedicado
    pertencente ao seu namespace de usuário (veja `LOCAL.md`). Sem `nft`
    e a instalação da política, o candidato aborta antes de abrir o banco.
    Suba `serve`, confira `/livez`, `/readyz`, autenticação e
   leitura de dados, e só então reabra o tráfego.
4. Se falhar, pare o candidato e preserve o estado pós-upgrade para análise.
   Restaure o ponto pré-upgrade em destino separado, valide os dados e suba a
   versão anterior com a configuração correspondente. Migrações são só
   para a frente; não rode o binário antigo sobre dados migrados nem tente
   reverter o schema manualmente. Escritas pós-backup devem ser reconciliadas
   explicitamente; não estão na instalação restaurada.

`drill.py` ensaia esse fluxo com SQLite e snapshot a frio de todo o diretório
de dados, preservando a chave efêmera separadamente. Usa o launcher
assinado do candidato e namespaces de rede descartáveis. Também verifica
que o candidato recusa `migrate` fora do sandbox antes de tocar nos dados.
Exercita autenticação
até o início de MFA e testa que a sessão pós-upgrade não volta no rollback.
O ensaio não qualifica o backup cifrado nem PostgreSQL, S3 ou a recuperação
de objetos de uma instalação real.
