import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

export async function administrationJourney({
  step, evaluate, send, waitFor, fill, choose, submit, confirmSubmit, visit, has, writeCount,
  workspaceHash, npmHash, npmDocuments, cargoArchive, pubArchive, fixtureDir,
}) {
  const workspace = workspaceHash.split("/").at(-1);
  const workspaceAPI = "/api/v1/workspaces/" + workspace;
  const repositoryAPI = (hash) => workspaceAPI + "/repositories/" + hash.split("/").at(-1);
  const call = (method, path, body) => evaluate(`api(${JSON.stringify(method)}, ${JSON.stringify(path)}, ${JSON.stringify(body)})`);
  const createRepository = async (format) => {
    await visit(workspaceHash);
    await waitFor(has("Novo repositório"), "repository creation form");
    await fill("slug", "browser-" + format);
    await fill("display_name", "Browser " + format);
    await choose("format", format);
    await submit("Criar");
    await waitFor(has("ID do repositório"), format + " repository");
    return evaluate("location.hash");
  };
  const makePublisher = async (hash, account, format) => {
    await call("PUT", repositoryAPI(hash) + "/grants/" + account + "/publisher");
    return call("POST", workspaceAPI + "/service-accounts/" + account + "/tokens", {
      repository_id: hash.split("/").at(-1), kind: format + "-write", ttl_seconds: 3600,
    });
  };
  const protocol = async (method, path, authorization, type, body, expectedStatus, binary = false) => {
    const response = await evaluate(`(async () => {
      const res = await fetch(${JSON.stringify(path)}, {
        method: ${JSON.stringify(method)},
        headers: ${JSON.stringify({ Authorization: authorization, "Content-Type": type })},
        body: ${binary ? `Uint8Array.from(atob(${JSON.stringify(body)}), (byte) => byte.charCodeAt(0))` : JSON.stringify(body)},
      });
      return { status: res.status, location: res.headers.get("location"), text: await res.text() };
    })()`);
    if (response.status !== expectedStatus) {
      throw new Error(`${method} fixture request: expected ${expectedStatus}, got ${response.status} ${response.text}`);
    }
    return response;
  };

  step("Cargo, npm and Pub review policies and explicit grants");
  const cargoHash = await createRepository("cargo");
  const pubHash = await createRepository("pub");
  const genericHash = await createRepository("generic");
  const ociHash = await createRepository("oci");
  for (const hash of [cargoHash, npmHash, pubHash]) {
    await visit(hash + "/reviews");
    await waitFor(has("A fila exige uma concessão explícita"), "manager without reviewer grant");
    await submit("Ligar revisão");
    await waitFor(has("Revisão humana: ligada"), "review policy saved");
    await submit("Aplicar concessão");
    await waitFor(has("Nenhum envio pendente"), "review queue after explicit grant");
    if (hash !== npmHash) {
      await choose("reviewer_action", "DELETE");
      await submit("Aplicar concessão");
      await waitFor(has("A fila exige uma concessão explícita"), "review queue after revocation");
    }
  }

  step("approve Cargo and Pub receipts submitted through their native protocols");
  const account = await call("POST", workspaceAPI + "/service-accounts", { description: "Browser fixture publisher" });
  const cargoToken = await makePublisher(cargoHash, account.user_id, "cargo");
  const cargoPath = "/cargo/" + workspace + "/" + cargoHash.split("/").at(-1) + "/api/v1/crates/new";
  const metadata = Buffer.from(JSON.stringify({ name: "browser_crate", vers: "1.0.0", deps: [], features: {} }));
  const archiveBytes = Buffer.from(cargoArchive, "base64");
  const frame = Buffer.alloc(8 + metadata.length + archiveBytes.length);
  frame.writeUInt32LE(metadata.length);
  metadata.copy(frame, 4);
  frame.writeUInt32LE(archiveBytes.length, 4 + metadata.length);
  archiveBytes.copy(frame, 8 + metadata.length);
  const pushCargo = (status) => protocol("PUT", cargoPath, cargoToken.bearer, "application/octet-stream", frame.toString("base64"), status, true);
  await pushCargo(409);
  await visit(cargoHash + "/reviews");
  await waitFor(has("A fila exige uma concessão explícita"), "revoked Cargo reviewer cannot list pending receipt");
  await submit("Aplicar concessão");
  await waitFor(has("browser_crate@1.0.0"), "Cargo receipt in review");
  await confirmSubmit("Aprovar");
  await waitFor(has("Aprovação registrada"), "Cargo approval feedback");
  await pushCargo(200);

  const pubToken = await makePublisher(pubHash, account.user_id, "pub");
  const pubAuth = "Bearer " + pubToken.bearer;
  const pubBase = "/pub/" + workspace + "/" + pubHash.split("/").at(-1);
  const session = JSON.parse((await protocol("GET", pubBase + "/api/packages/versions/new", pubAuth, "application/json", undefined, 200)).text);
  const pubUpload = await evaluate(`(async () => {
    const session = ${JSON.stringify(session)};
    const url = new URL(session.url, location.origin);
    if (url.origin !== location.origin) throw new Error("nonlocal Pub upload");
    const form = new FormData();
    for (const [key, value] of Object.entries(session.fields)) form.append(key, value);
    const archive = Uint8Array.from(atob(${JSON.stringify(pubArchive)}), (byte) => byte.charCodeAt(0));
    form.append("file", new Blob([archive]), "package.tar.gz");
    const response = await fetch(url, { method: "POST", headers: { Authorization: ${JSON.stringify(pubAuth)} }, body: form });
    return { status: response.status, location: response.headers.get("location") };
  })()`);
  if (pubUpload.status !== 204 || !pubUpload.location) throw new Error("Pub receipt upload failed: " + pubUpload.status);
  const finalize = new URL(pubUpload.location, "https://local.invalid").pathname;
  await protocol("GET", finalize, pubAuth, "application/json", undefined, 409);
  await visit(pubHash + "/reviews");
  await submit("Aplicar concessão");
  await waitFor(has("browser_package@1.0.0"), "Pub receipt in review");
  await confirmSubmit("Aprovar");
  await waitFor(has("Aprovação registrada"), "Pub approval feedback");
  await protocol("GET", finalize, pubAuth, "application/json", undefined, 200);

  step("approve and reject real npm receipts in the browser");
  const npmToken = await makePublisher(npmHash, account.user_id, "npm");
  const npmAuth = "Bearer " + npmToken.bearer;
  const npmPath = "/npm/" + workspace + "/" + npmHash.split("/").at(-1) + "/@fixture%2fbrowser";
  await protocol("PUT", npmPath, npmAuth, "application/json", npmDocuments[0], 409);
  await visit(npmHash + "/reviews");
  await waitFor(has("@fixture/browser@1.0.0"), "first receipt");
  const archive = await evaluate(`(async () => {
    const response = await fetch(document.querySelector('a[href$="/archive"]').href);
    return [response.status, response.headers.get("content-disposition"), (await response.arrayBuffer()).byteLength];
  })()`);
  if (archive[0] !== 200 || archive[1] !== "attachment" || !archive[2]) throw new Error("review archive unavailable");
  await confirmSubmit("Aprovar", false);
  await protocol("PUT", npmPath, npmAuth, "application/json", npmDocuments[0], 409);
  await confirmSubmit("Aprovar");
  await waitFor(has("Aprovação registrada"), "approval feedback");
  await protocol("PUT", npmPath, npmAuth, "application/json", npmDocuments[0], 201);
  await protocol("PUT", npmPath, npmAuth, "application/json", npmDocuments[1], 409);
  await visit(pubHash + "/reviews");
  await visit(npmHash + "/reviews");
  await waitFor(has("@fixture/browser@2.0.0"), "second receipt");
  const reasonName = await evaluate("document.querySelector('[name^=reason-]').name");
  await fill(reasonName, "Fixture rejeitada");
  await submit("Rejeitar");
  await waitFor(has("Envio rejeitado."), "rejection recorded");
  await waitFor(has("Nenhum envio pendente"), "rejected receipt removed from queue");

  step("delegated reviewer reaches the queue without administrative metadata access");
  const signup = await call("GET", "/api/v1/admin/signup-policy");
  if (signup.policy === "closed") await call("PUT", "/api/v1/admin/signup-policy", { policy: "invitations" });
  const invitation = await call("POST", workspaceAPI + "/invitations", { role: "member", ttl_seconds: 3600 });
  const reviewerLogin = "browser.reviewer";
  const reviewerPassword = "synthetic-browser-reviewer-password";
  const logout = async () => {
    await evaluate("document.getElementById('logout').click()");
    await waitFor(has("Entrar com passkey"), "signed out");
  };
  const adminLogin = async () => {
    await submit("Entrar com passkey");
    await waitFor(has("Novo workspace"), "admin signed in");
  };
  await logout();
  await visit("#/invite?" + new URLSearchParams({ token: invitation.token }));
  await waitFor(has("Criar conta"), "reviewer invitation redemption");
  await fill("login_name", reviewerLogin);
  await fill("display_name", "Browser Reviewer");
  await fill("password", reviewerPassword);
  await submit("Criar conta");
  await waitFor(has("Entrar com passkey"), "reviewer created");
  await adminLogin();
  await visit(npmHash + "/reviews");
  const reviewer = await evaluate("[...document.getElementById('reviewer').options].find((option) => option.textContent.includes('browser.reviewer')).value");
  await choose("reviewer", reviewer);
  await submit("Aplicar concessão");
  await waitFor(has("Revisão concedida."), "delegated reviewer grant");
  const delegatedLink = await evaluate("document.querySelector('a[href*=\"/review?\"]').getAttribute('href')");
  if (signup.policy === "closed") await call("PUT", "/api/v1/admin/signup-policy", { policy: "closed" });
  await logout();
  await fill("login_name", reviewerLogin);
  await fill("password", reviewerPassword);
  await submit("Entrar");
  await waitFor(has("Browser Team"), "reviewer workspace");
  await visit(delegatedLink);
  await waitFor(has("Nenhum envio pendente"), "delegated queue is accessible");
  await waitFor(has("Só owners e administradores do workspace gerenciam a política."), "policy access remains restricted");
  if (await evaluate("[...document.querySelectorAll('button')].some((b) => b.textContent === 'Ligar revisão' || b.textContent === 'Aplicar concessão')")) {
    throw new Error("delegated reviewer received administrative controls");
  }
  await logout();
  await adminLogin();

  step("workspace and repository quotas with exact bytes");
  await visit("#/admin/quotas");
  await fill("workspace_id", workspace);
  await submit("Consultar quota");
  await waitFor(has("Limite do workspace"), "workspace quota");
  await choose("quota_mode", "limited");
  await fill("limit_bytes", "9007199254740993");
  await submit("Salvar quota");
  await waitFor(has("Limite atual: 9007199254740993 bytes"), "exact int64 quota round trip");
  const quotaPath = "/api/v1/admin/workspaces/" + workspace + "/generic-logical-quota";
  const firstQuota = await call("GET", quotaPath);
  await call("PUT", quotaPath, { mode: "unlimited", expected_revision: firstQuota.revision });
  await fill("limit_bytes", "4096");
  await submit("Salvar quota");
  await waitFor(has("A quota mudou"), "stale quota revision rejected");
  await submit("Consultar quota");
  await waitFor(has("Limite atual: sem limite"), "quota reloaded after conflict");
  const generic = genericHash.split("/").at(-1);
  await fill("repository_id", generic);
  await submit("Consultar quota");
  await waitFor(has("Limite do repositório"), "repository quota");
  await choose("quota_mode", "limited");
  await fill("limit_bytes", "0");
  await submit("Salvar quota");
  await waitFor(has("Limite atual: 0 bytes"), "zero quota");
  await choose("quota_mode", "unlimited");
  await submit("Salvar quota");
  await waitFor(has("Limite atual: sem limite"), "unlimited repository quota");

  step("visibility policy and explicit confirmation");
  await visit(genericHash + "/visibility");
  await choose("visibility", "unlisted");
  await confirmSubmit("Salvar visibilidade");
  await waitFor(has("A política da instalação não permite"), "private-only policy enforced");
  await visit("#/admin");
  await choose("visibility_policy", "private_and_unlisted");
  await submit("Salvar política de visibilidade");
  await waitFor(has("Política atual: Privado ou público não listado"), "updated installation policy");
  await visit(genericHash + "/visibility");
  await choose("visibility", "unlisted");
  const visibilityPath = repositoryAPI(genericHash) + "/visibility";
  const readVisibility = async () => {
    const { repositories } = await call("GET", workspaceAPI + "/repositories");
    return repositories.find((repository) => repository.repository_id === generic)?.visibility;
  };
  const beforeVisibilityCancel = writeCount("PATCH", visibilityPath);
  await confirmSubmit("Salvar visibilidade", false);
  if (await readVisibility() !== "private" || writeCount("PATCH", visibilityPath) !== beforeVisibilityCancel) {
    throw new Error("canceling visibility did not preserve the repository without a PATCH");
  }
  await confirmSubmit("Salvar visibilidade");
  await waitFor(has("Visibilidade atual: Público não listado"), "updated repository visibility");
  if (await readVisibility() !== "unlisted" || writeCount("PATCH", visibilityPath) !== beforeVisibilityCancel + 1) {
    throw new Error("confirming visibility did not send exactly one PATCH and update the repository");
  }
  await choose("visibility", "private");
  await submit("Salvar visibilidade");
  await waitFor(has("Visibilidade atual: Privado"), "restored private visibility");

  step("retry a dead job and release a restored job");
  await visit("#/admin/jobs");
  await waitFor(has("operation_failed"), "dead job fixture");
  await confirmSubmit("Tentar novamente");
  await waitFor(has("Nenhuma tarefa nesta página."), "job left dead queue");
  await visit("#/admin/jobs?queue=recovery");
  await waitFor(has("expire-go-uploads"), "held job fixture");
  const readRecoveryJobs = async () => (await call("GET", "/api/v1/admin/jobs/recovery")).jobs;
  const heldJob = (await readRecoveryJobs()).find((job) => job.kind === "expire-go-uploads");
  if (!heldJob?.job_id) throw new Error("missing recovery job in server queue");
  const releasePath = "/api/v1/admin/jobs/" + encodeURIComponent(heldJob.job_id) + "/release-recovery";
  const jobIsHeld = async () => (await readRecoveryJobs()).some((job) => job.job_id === heldJob.job_id);
  const beforeReleaseCancel = writeCount("POST", releasePath);
  await confirmSubmit("Liberar tarefa", false);
  if (!await jobIsHeld() || writeCount("POST", releasePath) !== beforeReleaseCancel) {
    throw new Error("canceling release did not preserve the held job without a POST");
  }
  await confirmSubmit("Liberar tarefa");
  await waitFor(has("Nenhuma tarefa nesta página."), "job left recovery queue");
  if (await jobIsHeld() || writeCount("POST", releasePath) !== beforeReleaseCancel + 1) {
    throw new Error("confirming release did not send exactly one POST and remove the held job");
  }

  step("OCI review, immutability, nested-image tag removal and manifest removal");
  const ociToken = await makePublisher(ociHash, account.user_id, "oci");
  const ociAuth = "Bearer " + ociToken.bearer;
  await visit(ociHash + "/reviews");
  await submit("Ligar revisão");
  await waitFor(has("Revisão humana: ligada"), "OCI review policy saved");
  const image = "/v2/" + workspace + "/" + ociHash.split("/").at(-1) + "/team/browser";
  const digest = (body) => "sha256:" + createHash("sha256").update(body).digest("hex");
  const config = '{"os":"linux","architecture":"amd64"}';
  const blob = await protocol("POST", image + "/blobs/uploads/", ociAuth, "application/octet-stream", undefined, 202);
  const upload = new URL(blob.location, "https://local.invalid");
  upload.searchParams.set("digest", digest(config));
  await protocol("PUT", upload.pathname + upload.search, ociAuth, "application/octet-stream", config, 201);
  const manifestType = "application/vnd.oci.image.manifest.v1+json";
  const manifest = JSON.stringify({ schemaVersion: 2, mediaType: manifestType, config: {
    mediaType: "application/vnd.oci.image.config.v1+json", digest: digest(config), size: Buffer.byteLength(config),
  }, layers: [] });
  await protocol("PUT", image + "/manifests/v1", ociAuth, manifestType, manifest, 403);
  await visit(ociHash + "/oci");
  await visit(ociHash + "/reviews");
  await waitFor(has("team/browser:v1"), "pending OCI manifest");
  const preview = await evaluate(`fetch(document.querySelector('a[href$="/manifest"]').href).then(async (r) => [r.status, await r.text()])`);
  if (preview[0] !== 200 || preview[1] !== manifest) throw new Error("wrong OCI review manifest");
  await confirmSubmit("Aprovar");
  await waitFor(has("Envio aprovado e publicado."), "OCI approval published manifest");
  await visit(ociHash + "/oci");
  await submit("Tornar tags imutáveis");
  await waitFor(has("Política atual: imutáveis"), "OCI policy saved");
  await fill("image", "team/browser");
  await fill("tag", "v1");
  await confirmSubmit("Remover tag");
  await waitFor(has("Tag removida."), "OCI tag removed");
  await fill("digest", digest(manifest));
  await confirmSubmit("Remover manifesto");
  await waitFor(has("Tags removidas: 0"), "OCI manifest removed after deleting its tag");

  step("upload, publish, reload the manifest, and download a generic artifact");
  const me = await call("GET", "/api/v1/auth/session");
  for (const role of ["publisher", "reader"]) {
    await call("PUT", repositoryAPI(genericHash) + "/grants/" + me.user_id + "/" + role);
  }
  await visit(genericHash + "/artifacts");
  await waitFor(has("Reservar envio"), "generic upload form");
  const content = "synthetic browser artifact\n";
  const fixture = join(fixtureDir, "browser-upload.txt");
  await writeFile(fixture, content);
  const { root } = await send("DOM.getDocument");
  const { nodeId } = await send("DOM.querySelector", { nodeId: root.nodeId, selector: "input[type=file]" });
  await send("DOM.setFileInputFiles", { nodeId, files: [fixture] });
  await fill("collection", "browser");
  await fill("version", "1.0.0");
  await submit("Reservar envio");
  await waitFor(has("Enviar arquivo reservado"), "generic reservation");
  await submit("Enviar arquivo reservado");
  await waitFor(has("Arquivo enviado."), "generic upload");
  const version = await evaluate("document.querySelector('[name=publish_version_id]').value");
  await confirmSubmit("Publicar versão");
  await waitFor(has("Versão publicada."), "generic publication");
  await fill("version_id", version);
  await submit("Consultar versão");
  await waitFor("location.hash.includes('version_id=')", "version in URL");
  await send("Page.reload");
  await waitFor(has("Gerar link temporário"), "published manifest after reload");
  await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
  await waitFor("innerWidth === 390 && document.documentElement.scrollWidth <= innerWidth", "artifact controls fit a narrow viewport");
  await send("Emulation.clearDeviceMetricsOverride");
  await submit("Gerar link temporário");
  await waitFor(has("Baixar browser-upload.txt"), "download link issued");
  const download = await evaluate("document.querySelector('.download-link a').href");
  if (!download.startsWith("https://assets.localhost:")) throw new Error("wrong asset origin");
  const downloadDir = join(fixtureDir, "downloads");
  await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: downloadDir });
  await evaluate("document.querySelector('.download-link a').click(); true");
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    const received = await readFile(join(downloadDir, "browser-upload.txt"), "utf8").catch(() => null);
    if (received === content) {
      await visit("#/admin/quotas?" + new URLSearchParams({ workspace_id: workspace }));
      await waitFor(has(`Reservado: 0 bytes · publicado: ${Buffer.byteLength(content)} bytes`), "aggregate usage after publication");
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error("downloaded artifact did not match the uploaded bytes");
}
