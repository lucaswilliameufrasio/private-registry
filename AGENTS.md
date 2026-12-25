# private-registry

## Regras de negócio

- **Procure a regra existente primeiro:** antes de criar função, validação ou cálculo que implemente uma regra de negócio, carregue a skill `lean-implementation` (`lucaswilliameufrasio/agent-skills`). Em edições rotineiras (texto, renomeação, teste isolado), não carregue.

## Interface web

Para mudanças em `internal/webui/static/`, siga o [sistema visual do Private Registry](docs/design-system.md) e preserve os contratos da [interface web embutida](docs/adr/0052-web-interface.md).
