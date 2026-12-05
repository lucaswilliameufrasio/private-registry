import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

function required(name) {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Variável obrigatória ausente: ${name}`);
  }
  return value;
}

function registryID(name) {
  const value = required(name);
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(value)) {
    throw new Error(`${name} deve ser um UUID do registry`);
  }
  return value;
}

async function requestJSON(url, options, stage) {
  let response;
  try {
    response = await fetch(url, {
      ...options,
      redirect: 'error',
      signal: AbortSignal.timeout(15000),
    });
  } catch {
    throw new Error(`${stage}: falha de conexão ou redirecionamento`);
  }
  if (!response.ok) {
    throw new Error(`${stage}: HTTP ${response.status}`);
  }
  try {
    return await response.json();
  } catch {
    throw new Error(`${stage}: resposta JSON inválida`);
  }
}

async function exchangeGitHubToken(origin, workspaceID, repositoryID) {
  const issuerRequest = new URL(required('ACTIONS_ID_TOKEN_REQUEST_URL'));
  if (issuerRequest.protocol !== 'https:' || issuerRequest.username || issuerRequest.password) {
    throw new Error('A URL de emissão OIDC deve usar HTTPS sem credenciais na URL');
  }
  issuerRequest.searchParams.set('audience', origin);
  const identity = await requestJSON(issuerRequest, {
    headers: { Authorization: `Bearer ${required('ACTIONS_ID_TOKEN_REQUEST_TOKEN')}` },
  }, 'Emissão OIDC');
  if (typeof identity?.value !== 'string' || !identity.value) {
    throw new Error('Emissão OIDC: JWT ausente');
  }
  const exchange = await requestJSON(`${origin}/api/v1/trusted-publishing/github/exchange`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      token: identity.value,
      workspace_id: workspaceID,
      repository_id: repositoryID,
    }),
  }, 'Troca no registry');
  return exchange?.write?.bearer;
}

async function publish() {
  const origin = required('REGISTRY_ORIGIN');
  const parsed = new URL(origin);
  if (parsed.protocol !== 'https:' || parsed.origin !== origin) {
    throw new Error('REGISTRY_ORIGIN deve ser a origem canônica HTTPS, sem caminho nem barra final');
  }
  const workspaceID = registryID('REGISTRY_WORKSPACE_ID');
  const repositoryID = registryID('REGISTRY_REPOSITORY_ID');
  let packageName;
  try {
    packageName = JSON.parse(readFileSync('package.json', 'utf8')).name;
  } catch {
    throw new Error('package.json ausente ou inválido');
  }
  if (typeof packageName !== 'string' || !packageName) {
    throw new Error('package.json precisa do nome do pacote');
  }
  const path = `/npm/${workspaceID}/${repositoryID}/`;
  const registry = `${origin}${path}`;
  const registryFlags = [`--registry=${registry}`];
  const scope = packageName.match(/^(@[a-z0-9._-]+)\//)?.[1];
  if (scope) {
    registryFlags.push(`--${scope}:registry=${registry}`);
  }

  let bearer;
  switch (process.argv[2]) {
    case 'github-oidc':
      bearer = await exchangeGitHubToken(origin, workspaceID, repositoryID);
      break;
    case 'gitea-token':
      bearer = required('REGISTRY_NPM_WRITE_TOKEN');
      break;
    default:
      throw new Error('Escolha github-oidc ou gitea-token');
  }
  if (typeof bearer !== 'string' || !/^prnw_[A-Za-z0-9._-]+$/.test(bearer)) {
    throw new Error('Token npm-write ausente ou inválido');
  }

  const temporary = mkdtempSync(join(tmpdir(), 'private-registry-npm-'));
  try {
    const npmrc = join(temporary, 'npmrc');
    writeFileSync(npmrc, `//${parsed.host}${path}:_authToken=\${PRIVATE_REGISTRY_NPM_AUTH}\n`, { mode: 0o600 });
    const npmEnvironment = { ...process.env, PRIVATE_REGISTRY_NPM_AUTH: bearer };
    delete npmEnvironment.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
    delete npmEnvironment.ACTIONS_ID_TOKEN_REQUEST_URL;
    delete npmEnvironment.REGISTRY_NPM_WRITE_TOKEN;
    const result = spawnSync('npm', [
      'publish', ...registryFlags, `--userconfig=${npmrc}`, '--dry-run=false',
      `--cache=${join(temporary, 'cache')}`, '--ignore-scripts', '--no-audit',
      '--no-provenance', '--fetch-retries=0', '--loglevel=error', '--logs-max=0',
    ], { env: npmEnvironment, encoding: 'utf8' });
    if (result.status !== 0) {
      const detail = (result.stderr || '').replaceAll(bearer, '[oculto]').trim();
      if (detail) {
        console.error(detail);
      }
      throw new Error(`npm publish falhou (${result.error?.code || result.signal || result.status})`);
    }
    console.log('npm publish concluído');
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
}

publish().catch((error) => {
  console.error(error instanceof TypeError ? 'URL de publicação inválida' : error.message);
  process.exitCode = 1;
});
