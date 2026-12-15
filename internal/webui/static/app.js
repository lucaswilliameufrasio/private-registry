"use strict";

// Puxiri web interface. Plain browser JavaScript, no build step and
// no third-party code. Every value from the server is inserted as text, never
// as HTML.

const app = document.getElementById("app");
const state = { session: null, methods: null };

const FORMATS = ["generic", "go", "cargo", "npm", "pub", "oci"];
const WRITE_KINDS = { cargo: "cargo-write", npm: "npm-write", pub: "pub-write", oci: "oci-write" };
const WRITE_TOKEN_PATHS = { cargo: "cargo-write-tokens", npm: "npm-write-tokens", pub: "pub-write-tokens", oci: "oci-write-tokens" };
const REVIEW_FORMATS = ["cargo", "npm", "pub", "oci"];
const VISIBILITY = { private: "Privado", unlisted: "Público não listado", listed: "Público listado" };
const VISIBILITY_POLICIES = { private_only: "Somente privado", private_and_unlisted: "Privado ou público não listado", all: "Todos os níveis" };
const UUID_PATTERN = "[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}";
const UUID = new RegExp("^" + UUID_PATTERN + "$");
const MESSAGES = {
  authentication_failed: "Não foi possível autenticar.",
  PASSKEY_REQUIRED: "Use sua passkey para entrar.",
  mfa_required: "Esta ação exige um segundo fator. Cadastre TOTP ou uma passkey em Conta.",
  reauthentication_required: "Por segurança, entre de novo para confirmar sua identidade.",
  csrf_failed: "Sessão inválida. Recarregue a página.",
  forbidden: "Você não tem permissão para isso.",
  rate_limited: "Muitas tentativas. Aguarde um pouco.",
  signup_closed: "O cadastro por convite está desligado nesta instalação.",
  login_name_taken: "Esse nome de login já existe.",
  invitation_unavailable: "Convite inválido, expirado ou já usado.",
  recovery_unavailable: "Link de recuperação inválido, expirado ou já usado.",
  invalid_password: "A senha precisa ter pelo menos 15 caracteres.",
  temporarily_unavailable: "Serviço temporariamente indisponível.",
  email_unavailable: "O envio de e-mail não está configurado nesta instalação.",
  no_verified_email: "Essa conta não tem e-mail confirmado.",
  invalid_email: "Endereço de e-mail inválido.",
  too_many_requests: "Muitos pedidos de confirmação. Tente de novo mais tarde.",
  verification_unavailable: "Link de confirmação inválido, expirado ou já usado.",
  revision_conflict: "O registro mudou. Recarregue a seção antes de tentar novamente.",
  review_policy_revision_conflict: "A política mudou. Recarregue a seção antes de tentar novamente.",
  logical_quota_revision_conflict: "A quota mudou. Consulte o limite atual antes de tentar novamente.",
  dead_job_revision_conflict: "A tarefa mudou. Recarregue a lista antes de tentar novamente.",
  recovery_job_revision_conflict: "A tarefa mudou ou não pode ser liberada. Recarregue a lista.",
  logical_quota_exceeded: "O limite de armazenamento foi atingido.",
  visibility_not_permitted: "A política da instalação não permite essa visibilidade.",
  self_review_forbidden: "Quem enviou não pode decidir sobre o próprio envio.",
  review_unavailable: "Este envio não está mais disponível para revisão.",
  manifest_in_use: "O manifesto ainda é referenciado e não pode ser removido.",
};

// ---------- helpers ----------

function el(tag, attributes, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attributes || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "class") node.className = value;
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return node;
}

function cookie(name) {
  for (const part of document.cookie.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return decodeURIComponent(rest.join("="));
  }
  return "";
}

class ApiError extends Error {
  constructor(status, code) {
    super(MESSAGES[code] || code || "HTTP " + status);
    this.status = status;
    this.code = code;
  }
}

async function api(method, path, body, raw, contentType = "application/json") {
  const headers = {};
  if (method !== "GET") headers["X-CSRF-Token"] = cookie("__Host-registry-csrf");
  let payload;
  if (raw !== undefined) {
    payload = raw;
    headers["Content-Type"] = contentType;
  } else if (body !== undefined) {
    payload = JSON.stringify(body);
    headers["Content-Type"] = "application/json";
  }
  const response = await fetch(path, { method, headers, body: payload, credentials: "same-origin", cache: "no-store" });
  if (response.status === 204) return null;
  const text = await response.text();
  // Keep int64 values exact for quota display and compare-and-swap writes.
  const data = text && (response.headers.get("content-type") || "").includes("application/json")
    ? JSON.parse(text, (_key, value, context) =>
      typeof value === "number" && !Number.isSafeInteger(value) && /^-?\d+$/.test(context?.source || "")
        ? context.source : value)
    : null;
  if (!response.ok) {
    const code = data && data.error && (data.error.code || data.error);
    const error = new ApiError(response.status, typeof code === "string" ? code : "");
    if (error.code === "reauthentication_required") {
      toast(error.message, true);
      setTimeout(() => go("#/login"), 1200);
    }
    throw error;
  }
  return data;
}

function toast(message, isError) {
  const node = document.getElementById("toast");
  node.textContent = message;
  node.className = isError ? "error" : "";
  node.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => { node.hidden = true; }, 5000);
}

function go(hash) { if (location.hash === hash) render(); else location.hash = hash; }

function when(promise) {
  return promise.catch((error) => { toast(error.message, true); throw error; });
}

function formatDate(value) {
  if (!value) return "";
  const date = new Date(value);
  return isNaN(date) ? value : date.toLocaleString(document.documentElement.lang);
}

function field(label, input) { return [el("label", { for: input.id }, label), input]; }

function table(headers, rows, emptyMessage = "Nada aqui ainda.") {
  return el("div", { class: "table-scroll" },
    el("table", {}, el("thead", {}, el("tr", {}, headers.map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", {}, rows.length ? rows : el("tr", {}, el("td", { colspan: headers.length, class: "empty-state" }, emptyMessage)))));
}

// pagedTable owns one bounded list and its "load more" control. fetchPage
// receives the cursor and returns the rows plus the next cursor.
function pagedTable(headers, fetchPage, emptyMessage = "Nada aqui ainda.") {
  const rows = [];
  const tableHost = el("div");
  const button = el("button", { type: "button", class: "secondary", hidden: true }, "Carregar mais");
  let cursor = "";
  let loading = false;
  function draw() {
    tableHost.replaceChildren(table(headers, rows, emptyMessage));
    button.hidden = !button.dataset.more;
  }
  async function load() {
    if (loading || button.dataset.done === "1") return;
    loading = true;
    button.disabled = true;
    try {
      const page = await fetchPage(cursor);
      rows.push(...page.rows);
      cursor = page.cursor || "";
      button.dataset.more = page.more ? "1" : "";
      button.dataset.done = page.more ? "" : "1";
      draw();
    } finally {
      loading = false;
      button.disabled = false;
    }
  }
  button.addEventListener("click", () => { load().catch(() => {}); });
  return { node: el("div", {}, tableHost, button), load, rows };
}

function secret(title, value, note) {
  return el("div", { class: "panel" }, el("strong", {}, title), el("code", { class: "secret" }, value),
    el("p", { class: "muted" }, note || "Copie agora: não será mostrado de novo."),
    el("button", { class: "secondary", type: "button", onclick: () => navigator.clipboard && navigator.clipboard.writeText(value).then(() => toast("Copiado.")) }, "Copiar"));
}

function form(submitLabel, children, onsubmit, submitStyle = "") {
  const node = el("form", {}, children, el("div", { class: "actions" }, el("button", { type: "submit", class: submitStyle }, submitLabel)));
  node.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = node.querySelector("button[type=submit]");
    button.disabled = true;
    try { await onsubmit(new FormData(node)); } catch (error) { if (!(error instanceof ApiError)) toast(error.message, true); }
    finally { button.disabled = false; }
  });
  return node;
}

function input(name, attributes) { return el("input", Object.assign({ name, id: name }, attributes || {})); }

function select(name, options, selected) {
  return el("select", { name, id: name }, options.map((value) => el("option", { value, selected: value === selected }, value)));
}

function labeledSelect(name, options, selected) {
  return el("select", { name, id: name }, Object.entries(options).map(([value, label]) =>
    el("option", { value, selected: value === selected }, label)));
}

function panel(title, ...content) {
  return el("section", { class: "panel" }, el("h2", {}, title), content);
}

function pageHeading(section, title, description) {
  return el("div", { class: "page-heading" }, el("p", { class: "eyebrow" }, section),
    el("h1", {}, title), description && el("p", { class: "muted" }, description));
}

function actionButton(label, run, style = "secondary") {
  return el("button", { type: "button", class: style, onclick: async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      await run();
    } catch (error) {
      toast(error.message, true);
    } finally {
      button.disabled = false;
    }
  } }, label);
}

async function loadPanel(title, load, forbidden, unavailable) {
  try {
    return await load();
  } catch (error) {
    if (error.status === 403 && forbidden) {
      return panel(title, el("p", { class: "muted" }, forbidden));
    }
    if (error.status === 404 && unavailable) {
      return panel(title, el("p", { class: "muted" }, unavailable));
    }
    const hash = location.hash;
    return panel(title, el("p", { class: "error" }, error.message), actionButton("Recarregar", () => go(hash)));
  }
}

function cursorPath(path, key, cursor) {
  return cursor ? path + (path.includes("?") ? "&" : "?") + new URLSearchParams({ [key]: cursor }) : path;
}

function pageLinks(hash, cursor, next) {
  return el("div", { class: "actions" },
    cursor && el("a", { href: hash }, "Primeira página"),
    next && el("a", { href: cursorPath(hash, "after", next) }, "Próxima página"));
}

function jsonInteger(value) {
  if (typeof value === "number" && !Number.isSafeInteger(value)) {
    throw new Error("Este navegador não lê o número inteiro retornado com precisão.");
  }
  const digits = String(value);
  if (!/^(0|[1-9]\d{0,18})$/.test(digits) || BigInt(digits) > 9223372036854775807n) {
    throw new Error("Informe um inteiro entre 0 e 9223372036854775807.");
  }
  return digits;
}

// Serialize integer fields as JSON numbers without rounding through Number.
function revisionedWrite(method, path, fields, integers) {
  const jsonFields = Object.entries(fields).map(([key, value]) => JSON.stringify(key) + ":" + JSON.stringify(value));
  for (const [key, value] of Object.entries(integers)) {
    jsonFields.push(JSON.stringify(key) + ":" + jsonInteger(value));
  }
  return api(method, path, undefined, "{" + jsonFields.join(",") + "}");
}

function uuidInput(name, attributes) {
  return input(name, { pattern: UUID_PATTERN, ...attributes });
}

function ttlSeconds(days) { return Math.round(Number(days || 0) * 86400); }

// ---------- WebAuthn ----------

const b64 = {
  decode(value) {
    const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
    return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0)).buffer;
  },
  encode(buffer) {
    let text = "";
    for (const byte of new Uint8Array(buffer)) text += String.fromCharCode(byte);
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  },
};

function credentialJSON(credential) {
  const response = {};
  for (const key of ["clientDataJSON", "attestationObject", "authenticatorData", "signature", "userHandle"]) {
    if (credential.response[key]) response[key] = b64.encode(credential.response[key]);
  }
  if (credential.response.getTransports) response.transports = credential.response.getTransports();
  return JSON.stringify({ id: credential.id, rawId: b64.encode(credential.rawId), type: credential.type, response, clientExtensionResults: credential.getClientExtensionResults(), authenticatorAttachment: credential.authenticatorAttachment || undefined });
}

async function passkeyLogin() {
  const options = await when(api("POST", "/api/v1/auth/passkeys/login/start"));
  const publicKey = options.publicKey;
  publicKey.challenge = b64.decode(publicKey.challenge);
  (publicKey.allowCredentials || []).forEach((c) => { c.id = b64.decode(c.id); });
  const credential = await navigator.credentials.get({ publicKey });
  await when(api("POST", "/api/v1/auth/passkeys/login/finish", undefined, credentialJSON(credential)));
  await loadSession();
  go("#/");
}

async function passkeyRegister(name) {
  const options = await when(api("POST", "/api/v1/auth/passkeys/registration/start", { name }));
  const publicKey = options.publicKey;
  publicKey.challenge = b64.decode(publicKey.challenge);
  publicKey.user.id = b64.decode(publicKey.user.id);
  (publicKey.excludeCredentials || []).forEach((c) => { c.id = b64.decode(c.id); });
  const credential = await navigator.credentials.create({ publicKey });
  await when(api("POST", "/api/v1/auth/passkeys/registration/finish", undefined, credentialJSON(credential)));
  toast("Passkey cadastrada.");
}

// ---------- session ----------

async function loadSession() {
  try { state.session = await api("GET", "/api/v1/auth/session"); } catch { state.session = null; }
  const signedIn = state.session && (state.session.level === "standard" || state.session.level === "mfa");
  document.getElementById("nav").hidden = !signedIn;
  const admin = document.getElementById("nav-admin");
  admin.hidden = !(signedIn && state.session.instance_admin);
  if (!admin.hidden) refreshEmailAlert();
  return state.session;
}

// Administrators see a marker on the menu while emails are failing.
async function refreshEmailAlert() {
  const admin = document.getElementById("nav-admin");
  const status = await api("GET", "/api/v1/admin/email").catch(() => null);
  const failing = status && status.enabled && status.health !== "ok";
  admin.replaceChildren("Administração", failing ? el("span", { class: "badge alert", title: "Há e-mails com problema" }, " e-mail ") : "");
}

document.getElementById("logout").addEventListener("click", async () => {
  try { await api("POST", "/api/v1/auth/logout"); } catch { /* the session may already be gone */ }
  state.session = null;
  await loadSession();
  go("#/login");
});

// ---------- pages ----------

function loginPage(params) {
  const root = el("div", { class: "narrow" });
  const stage = el("div");
  const show = (...nodes) => stage.replaceChildren(...nodes);

  const loginName = input("login_name", { autocomplete: "username", required: true });
  const password = input("password", { type: "password", autocomplete: "current-password", required: true });
  const loginError = el("p", { class: "form-error", id: "login-error", tabindex: "-1", hidden: true });
  const passwordForm = form("Entrar", [field("Login", loginName), field("Senha", password), loginError], async (data) => {
    loginError.hidden = true;
    for (const control of [loginName, password]) control.removeAttribute("aria-describedby");
    try {
      const result = await api("POST", "/api/v1/auth/login", { login_name: data.get("login_name"), password: data.get("password") });
      await nextStage(result.stage);
    } catch (error) {
      loginError.textContent = error.code === "authentication_failed" ? error.message + " Confira o login e a senha." : error.message;
      loginError.hidden = false;
      for (const control of [loginName, password]) control.setAttribute("aria-describedby", loginError.id);
      loginError.focus();
    }
  });

  async function nextStage(name) {
    if (name === "authenticated") { await loadSession(); go("#/"); return; }
    if (name === "mfa_challenge") {
      show(el("h2", {}, "Segundo fator"), form("Confirmar", [field("Código do aplicativo ou código de recuperação", input("code", { autocomplete: "one-time-code", required: true }))], async (data) => {
        await when(api("POST", "/api/v1/auth/mfa/challenge", { code: data.get("code") }));
        await loadSession();
        go("#/");
      }));
      return;
    }
    if (name === "mfa_enrollment") {
      const enrollment = await when(api("POST", "/api/v1/auth/mfa/enrollment"));
      show(el("h2", {}, "Cadastre o TOTP"), el("p", { class: "muted" }, "Esta conta precisa de um segundo fator. Adicione esta chave ao seu aplicativo autenticador:"),
        el("code", { class: "secret" }, enrollment.secret), el("code", { class: "secret" }, enrollment.otpauth_url),
        form("Confirmar", [field("Código de 6 dígitos", input("code", { autocomplete: "one-time-code", required: true }))], async (data) => {
          const result = await when(api("POST", "/api/v1/auth/mfa/enrollment/complete", { code: data.get("code") }));
          await loadSession();
          show(secret("Códigos de recuperação", result.recovery_codes.join("  "), "Guarde num lugar seguro. Cada código funciona uma vez."), el("button", { type: "button", onclick: () => go("#/") }, "Continuar"));
        }));
    }
  }

  const methods = el("div", { class: "actions" });
  if (state.methods && state.methods.passkeys && window.PublicKeyCredential) methods.append(el("button", { type: "button", class: "secondary", onclick: () => passkeyLogin().catch(() => {}) }, "Entrar com passkey"));
  if (state.methods && state.methods.muira) methods.append(el("button", { type: "button", class: "secondary", onclick: () => { location.href = "/api/v1/auth/muira/start"; } }, "Entrar com Muira"));

  const forgot = state.methods && state.methods.email_recovery ? el("p", { class: "muted" }, el("a", { href: "#/forgot" }, "Esqueci minha senha")) : "";
  show(passwordForm, methods, forgot);
  root.append(el("div", { class: "panel" }, pageHeading("Acesso à instalação", "Entrar", "Use sua conta para acessar os workspaces desta instalação."), stage));
  const errorCode = params.get("error");
  if (errorCode) toast(errorCode === "PASSKEY_REQUIRED" ? MESSAGES.PASSKEY_REQUIRED : "A autenticação externa falhou.", true);
  const pendingStage = params.get("stage") ||
    (state.session && state.session.level === "enrollment_only" ? "mfa_enrollment" : "") ||
    (state.session && state.session.level === "mfa_challenge" ? "mfa_challenge" : "");
  if (pendingStage) nextStage(pendingStage).catch((error) => toast(error.message, true));
  return root;
}

async function workspacesPage() {
  const listing = pagedTable(["Nome", "Slug", "Seu papel"], async (cursor) => {
    const suffix = cursor ? "&after_workspace_id=" + encodeURIComponent(cursor) : "";
    const data = await when(api("GET", "/api/v1/workspaces?limit=50" + suffix));
    return {
      rows: data.workspaces.map((w) => el("tr", {}, el("td", {}, el("a", { href: "#/w/" + w.workspace_id }, w.display_name)), el("td", {}, el("code", {}, w.slug)), el("td", {}, w.role))),
      more: data.has_more,
      cursor: data.next_cursor,
    };
  }, "Você ainda não tem workspaces. Crie um abaixo para começar.");
  await listing.load();
  return el("div", {}, pageHeading("Catálogo", "Workspaces", "Escolha um workspace para acessar seus repositórios e membros."),
    el("div", { class: "panel" }, listing.node),
    el("div", { class: "panel" }, el("h2", {}, "Novo workspace"), form("Criar", [el("div", { class: "row" }, el("div", {}, field("Slug", input("slug", { required: true, pattern: "[a-z0-9-]+" }))), el("div", {}, field("Nome", input("display_name", { required: true }))))], async (form) => {
      const created = await when(api("POST", "/api/v1/workspaces", { slug: form.get("slug"), display_name: form.get("display_name") }));
      go("#/w/" + created.workspace_id);
    })));
}

function tabs(base, current, entries) {
  return el("nav", { class: "tabs", "aria-label": "Seções desta página" }, entries.map(([key, label]) =>
    el("a", { href: base + "/" + key, class: key === current ? "active" : "", "aria-current": key === current && "page" }, label)));
}

async function workspacePage(workspace, tab, params) {
  const base = "#/w/" + workspace;
  const current = await findScopedItem("/api/v1/workspaces", "workspace", workspace);
  if (!current) throw new Error("Workspace não encontrado.");
  const manager = current.role === "owner" || current.role === "administrator";
  const entries = [["repositories", "Repositórios"], ["members", "Membros"]];
  if (manager) {
    entries.push(["invitations", "Convites"], ["service-accounts", "Contas de serviço"]);
  }
  entries.push(["review", "Revisar por ID"], ["artifact", "Artefatos por ID"]);
  tab = tab || "repositories";
  const body = el("div");
  const page = el("div", {}, pageHeading("Workspace", current.display_name), tabs(base, tab, entries), body);
  if (state.session.instance_admin) {
    page.append(el("p", {}, el("a", { href: "#/admin/quotas?" + new URLSearchParams({ workspace_id: workspace }) }, "Quota do workspace")));
  }
  if (tab === "repositories") {
    body.append(manager ? await repositoriesTab(workspace, manager) :
      panel("Repositórios", el("p", { class: "muted" }, "Só owners e administradores podem listar repositórios. Use o ID de um repositório para acessar revisões ou artefatos com a concessão correspondente.")));
  }
  if (tab === "members") body.append(await membersTab(workspace, current.role));
  if (tab === "invitations" && manager) body.append(await invitationsTab(workspace, current.role));
  if (tab === "service-accounts" && manager) body.append(await serviceAccountsTab(workspace));
  if (tab === "review" || tab === "artifact") {
    body.append(await workspaceRepositoryTool(workspace, tab, params));
  }
  return page;
}

function workspaceToolLink(workspace, tab, repository) {
  const params = new URLSearchParams({ repository_id: repository.repository_id });
  if (tab === "review") params.set("format", repository.format);
  return "#/w/" + workspace + "/" + tab + "?" + params;
}

async function workspaceRepositoryTool(workspace, tab, params) {
  const review = tab === "review";
  const hash = "#/w/" + workspace + "/" + tab;
  const id = params.get("repository_id");
  const format = review ? params.get("format") || "cargo" : "generic";
  const picker = panel(review ? "Revisar por ID do repositório" : "Acessar artefatos por ID do repositório",
    form("Abrir repositório", [
      field("ID do repositório", uuidInput("tool_repository_id", { required: true, value: id || "" })),
      review && field("Formato", select("tool_format", REVIEW_FORMATS, format)),
    ], (data) => {
      const target = new URLSearchParams({ repository_id: data.get("tool_repository_id").trim().toLowerCase() });
      if (review) target.set("format", data.get("tool_format"));
      go(hash + "?" + target);
    }));
  if (!id) {
    return picker;
  }
  if (!UUID.test(id) || (review && !REVIEW_FORMATS.includes(format))) {
    picker.append(el("p", { class: "error" }, "Informe um ID válido e, para revisões, selecione o formato."));
    return picker;
  }
  const repository = { repository_id: id, format, display_name: id };
  const toolLink = workspaceToolLink(workspace, tab, repository);
  if (review) {
    return el("div", {}, picker, await reviewsTab(workspace, repository, params.get("after"), toolLink));
  }
  return el("div", {}, picker, await artifactsTab(workspace, repository, params.get("version_id"), toolLink));
}

async function repositoriesTab(workspace, manager) {
  const listing = pagedTable(["Repositório", "Formato", "Visibilidade"], async (cursor) => {
    const suffix = cursor ? "&after_repository_id=" + encodeURIComponent(cursor) : "";
    const data = await when(api("GET", "/api/v1/workspaces/" + workspace + "/repositories?limit=50" + suffix));
    return {
      rows: data.repositories.map((r) => el("tr", {}, el("td", {}, el("a", { href: "#/w/" + workspace + "/r/" + r.repository_id }, r.display_name)), el("td", {}, el("span", { class: "badge format" }, r.format)), el("td", {}, VISIBILITY[r.visibility] || r.visibility))),
      more: data.has_more,
      cursor: data.next_cursor,
    };
  });
  await listing.load();
  const nodes = [el("div", { class: "panel" }, listing.node)];
  if (manager) {
    nodes.push(el("div", { class: "panel" }, el("h2", {}, "Novo repositório"), form("Criar", [el("div", { class: "row" }, el("div", {}, field("Slug", input("slug", { required: true }))), el("div", {}, field("Nome", input("display_name", { required: true }))), el("div", {}, field("Formato", select("format", FORMATS, "npm"))))], async (form) => {
      const created = await when(api("POST", "/api/v1/workspaces/" + workspace + "/repositories", { slug: form.get("slug"), display_name: form.get("display_name"), format: form.get("format") }));
      go("#/w/" + workspace + "/r/" + created.repository_id);
    })));
  }
  return el("div", {}, nodes);
}

async function membersTab(workspace, role) {
  const data = await when(api("GET", "/api/v1/workspaces/" + workspace + "/members"));
  const canManage = role === "owner" || role === "administrator";
  const rows = data.members.map((m) => el("tr", {}, el("td", {}, m.display_name), el("td", {}, el("code", {}, m.login_name || "—")), el("td", {}, m.role, m.service_account ? " (serviço)" : ""), el("td", {}, el("code", {}, m.user_id)),
    el("td", {}, canManage && m.user_id !== state.session.user_id ? el("button", { class: "danger", type: "button", onclick: async () => {
      if (!confirm("Remover " + m.display_name + " do workspace?")) return;
      await when(api("DELETE", "/api/v1/workspaces/" + workspace + "/members/" + m.user_id));
      go("#/w/" + workspace + "/members");
    } }, "Remover") : "")));
  return el("div", { class: "panel" }, table(["Nome", "Login", "Papel", "ID", ""], rows));
}

async function invitationsTab(workspace, role) {
  const data = await when(api("GET", "/api/v1/workspaces/" + workspace + "/invitations"));
  const created = el("div");
  const roles = role === "owner" ? ["member", "administrator"] : ["member"];
  const rows = data.invitations.map((i) => el("tr", {}, el("td", {}, i.role), el("td", {}, i.email || "link"), el("td", {}, i.state), el("td", {}, formatDate(i.expires_at)),
    el("td", {}, i.state === "pending" ? el("button", { class: "danger", type: "button", onclick: async () => {
      await when(api("DELETE", "/api/v1/workspaces/" + workspace + "/invitations/" + i.invitation_id));
      go("#/w/" + workspace + "/invitations");
    } }, "Revogar") : "")));
  return el("div", {}, created, el("div", { class: "panel" }, el("h2", {}, "Novo convite"), form("Criar convite", [el("div", { class: "row" }, el("div", {}, field("Papel", select("role", roles, "member"))), el("div", {}, field("Validade (dias)", input("days", { type: "number", min: "1", max: "30", value: "7" }))),
    state.methods && state.methods.email_recovery ? el("div", {}, field("E-mail (opcional: envia o convite)", input("email", { type: "email", autocomplete: "off" }))) : "")], async (form) => {
    const email = (form.get("email") || "").trim();
    const invitation = await when(api("POST", "/api/v1/workspaces/" + workspace + "/invitations", { role: form.get("role"), ttl_seconds: ttlSeconds(form.get("days")), email: email || undefined }));
    if (invitation.email) {
      toast("Convite enviado para " + invitation.email + ".");
      go("#/w/" + workspace + "/invitations");
      return;
    }
    const link = location.origin + "/#/invite?token=" + encodeURIComponent(invitation.token);
    created.replaceChildren(secret("Link do convite", link, "Envie por um canal seu. Funciona uma vez e expira em " + formatDate(invitation.expires_at) + "."));
  })), el("div", { class: "panel" }, table(["Papel", "Enviado para", "Estado", "Expira", ""], rows)));
}

async function serviceAccountsTab(workspace) {
  const data = await when(api("GET", "/api/v1/workspaces/" + workspace + "/service-accounts"));
  const rows = data.service_accounts.map((a) => el("tr", {}, el("td", {}, a.description), el("td", {}, a.status), el("td", {}, el("code", {}, a.user_id)),
    el("td", {}, a.status === "active" ? el("button", { class: "danger", type: "button", onclick: async () => {
      if (!confirm("Desativar " + a.description + "? Os tokens dela param de funcionar.")) return;
      await when(api("DELETE", "/api/v1/workspaces/" + workspace + "/service-accounts/" + a.user_id));
      go("#/w/" + workspace + "/service-accounts");
    } }, "Desativar") : "")));
  return el("div", {}, el("div", { class: "panel" }, el("p", { class: "muted" }, "Contas de serviço não entram pela interface. Dê a elas grants nos repositórios e emita tokens ou configure trusted publishing na página do repositório."), table(["Descrição", "Estado", "ID", ""], rows)),
    el("div", { class: "panel" }, el("h2", {}, "Nova conta de serviço"), form("Criar", [field("Descrição", input("description", { required: true }))], async (form) => {
      await when(api("POST", "/api/v1/workspaces/" + workspace + "/service-accounts", { description: form.get("description") }));
      go("#/w/" + workspace + "/service-accounts");
    })));
}

async function findScopedItem(path, scope, id) {
  const key = scope + "_id";
  const items = scope === "workspace" ? "workspaces" : "repositories";
  let cursor = "";
  do {
    const params = new URLSearchParams({ limit: "100" });
    if (cursor) {
      params.set("after_" + key, cursor);
    }
    const page = await api("GET", path + "?" + params);
    const match = page[items].find((item) => item[key] === id);
    if (match) {
      return match;
    }
    cursor = page.next_cursor;
  } while (cursor);
  return null;
}

async function repositoryPage(workspace, repository, tab, params) {
  const current = await findScopedItem("/api/v1/workspaces/" + workspace + "/repositories", "repository", repository);
  if (!current) throw new Error("Repositório não encontrado.");
  const base = "#/w/" + workspace + "/r/" + repository;
  const entries = [["setup", "Como usar"], ["tokens", "Meus tokens"], ["grants", "Acesso"], ["visibility", "Visibilidade"]];
  if (WRITE_KINDS[current.format]) entries.push(["ci", "CI"]);
  if (REVIEW_FORMATS.includes(current.format)) entries.push(["reviews", "Revisões"]);
  if (current.format === "oci") entries.push(["oci", "Operações OCI"]);
  if (current.format === "generic") entries.push(["artifacts", "Artefatos"]);
  tab = tab || "setup";
  const body = el("div");
  const heading = el("div", { class: "page-heading" },
    el("a", { class: "breadcrumb", href: "#/w/" + workspace }, "← Voltar ao workspace"),
    el("p", { class: "eyebrow" }, "Repositório"),
    el("div", { class: "title-line" }, el("h1", {}, current.display_name), el("span", { class: "badge format" }, current.format)));
  const page = el("div", {}, heading, tabs(base, tab, entries), body);
  if (state.session.instance_admin && current.format === "generic") {
    page.append(el("p", {}, el("a", { href: "#/admin/quotas?" + new URLSearchParams({ workspace_id: workspace, repository_id: repository }) }, "Quota do repositório")));
  }
  if (tab === "setup") body.append(setupTab(workspace, current));
  if (tab === "tokens") body.append(await tokensTab(workspace, current));
  if (tab === "grants") body.append(await grantsTab(workspace, current));
  if (tab === "ci") body.append(await ciTab(workspace, current));
  if (tab === "visibility") body.append(await visibilityTab(workspace, current));
  if (tab === "reviews" && REVIEW_FORMATS.includes(current.format)) {
    body.append(await reviewsTab(workspace, current, params.get("after")));
  }
  if (tab === "oci" && current.format === "oci") body.append(await ociOperationsTab(workspace, current));
  if (tab === "artifacts" && current.format === "generic") body.append(await artifactsTab(workspace, current, params.get("version_id")));
  if (!entries.some(([key]) => key === tab)) body.append(panel("Seção indisponível"));
  return page;
}

function setupTab(workspace, repository) {
  const origin = location.origin;
  const host = location.host;
  const id = repository.repository_id;
  const snippets = {
    npm: "@escopo:registry=" + origin + "/npm/" + workspace + "/" + id + "/\n//" + host + "/npm/" + workspace + "/" + id + "/:_authToken=<TOKEN>",
    cargo: "[registries.private]\nindex = \"sparse+" + origin + "/cargo/" + workspace + "/" + id + "/index/\"\ncredential-provider = \"private-registry\"\n\n[credential-alias]\nprivate-registry = [\"registryctl\", \"-index\", \"sparse+" + origin + "/cargo/" + workspace + "/" + id + "/index/\", \"-read-token-file\", \"<arquivo>\", \"-write-token-file\", \"<arquivo>\"]",
    pub: "dart pub token add " + origin + "/pub/" + workspace + "/" + id,
    oci: "oras login " + host + " -u token --password-stdin <<< \"$TOKEN\"\noras push " + host + "/" + workspace + "/" + id + "/<imagem>:<tag> ./arquivo",
    go: "GOPROXY=" + origin + "/go/" + workspace + "/" + id + "\nGONOSUMDB=<seu módulo>\n# credenciais em ~/.netrc com o token de leitura",
    generic: "Envio e download pela API: /api/v1/workspaces/" + workspace + "/repositories/" + id + "/artifacts",
  };
  const snippet = snippets[repository.format];
  const configFile = { npm: ".npmrc", cargo: ".cargo/config.toml" }[repository.format];
  const tokensURL = "#/w/" + workspace + "/r/" + id + "/tokens";
  const configuration = panel("Configuração do cliente",
    el("p", { class: "muted" }, "Gere os tokens em ", el("a", { href: tokensURL }, "Meus tokens"), "."),
    snippet ? [
      configFile && el("span", { class: "command-label", translate: "no" }, configFile),
      el("pre", { class: "command-block", translate: "no" }, el("code", {}, snippet)),
      actionButton("Copiar configuração", async () => {
        if (!navigator.clipboard) {
          toast("Área de transferência indisponível. Selecione e copie o texto.", true);
          return;
        }
        try {
          await navigator.clipboard.writeText(snippet);
          toast("Configuração copiada.");
        } catch {
          toast("Não foi possível copiar. Selecione e copie o texto.", true);
        }
      }, ""),
    ] : el("p", { class: "muted" }, "Nenhum exemplo de configuração disponível para este formato."));
  const metadata = el("aside", { class: "panel inventory-meta", "aria-labelledby": "repository-identity" },
    el("h2", { id: "repository-identity" }, "Identificação"),
    el("dl", {}, el("dt", {}, "Visibilidade"), el("dd", {}, VISIBILITY[repository.visibility] || "—"),
      el("dt", {}, "ID do repositório"), el("dd", {}, el("code", { translate: "no" }, id))));
  return el("div", { class: "details-grid" }, configuration, metadata);
}

async function tokensTab(workspace, repository) {
  const shown = el("div");
  const tableHost = el("div");
  const more = el("button", { type: "button", class: "secondary", hidden: true }, "Carregar mais");
  const listing = el("div", { class: "panel" }, tableHost, more);
  const writePath = WRITE_TOKEN_PATHS[repository.format];
  const kinds = [{ kind: "read", label: "Leitura", path: "/api/v1/personal-read-tokens" }];
  if (writePath) kinds.push({ kind: "write", label: "Escrita", path: "/api/v1/" + writePath });
  const rows = [];
  const pages = kinds.map(() => ({ cursor: "", more: true }));
  function draw() {
    tableHost.replaceChildren(table(["Tipo", "Expira", "Estado", ""], rows));
    more.hidden = !pages.some((page) => page.more);
  }
  async function loadPage(index) {
    const page = pages[index];
    if (!page.more) return;
    const suffix = page.cursor ? "&after_token_id=" + encodeURIComponent(page.cursor) : "";
    const data = await when(api("GET", kinds[index].path + "?limit=50" + suffix));
    page.cursor = data.next_cursor || "";
    page.more = !!data.has_more;
    for (const t of data.tokens.filter((item) => item.repository_id === repository.repository_id)) {
      rows.push(el("tr", {}, el("td", {}, kinds[index].label), el("td", {}, formatDate(t.expires_at)), el("td", {}, t.revoked ? "revogado" : "ativo"),
        el("td", {}, t.revoked ? "" : el("button", { class: "danger", type: "button", onclick: async () => {
          await when(api("DELETE", kinds[index].path + "/" + t.token_id));
          await reset();
        } }, "Revogar"))));
    }
  }
  async function loadMore() {
    await Promise.all(kinds.map((_, index) => loadPage(index)));
    draw();
  }
  async function reset() {
    rows.length = 0;
    for (const page of pages) { page.cursor = ""; page.more = true; }
    draw();
    await loadMore();
  }
  more.addEventListener("click", () => { loadMore().catch(() => {}); });
  await reset();
  const kindsAvailable = ["read"].concat(writePath ? ["write"] : []);
  return el("div", {}, shown, el("div", { class: "panel" }, el("h2", {}, "Novo token"), el("p", { class: "muted" }, "Precisa de grant no repositório e de MFA recente."), form("Gerar", [el("div", { class: "row" }, el("div", {}, field("Tipo", select("kind", kindsAvailable, "read"))), el("div", {}, field("Validade (dias, até 30)", input("days", { type: "number", min: "1", max: "30", value: "30" }))))], async (form) => {
    const path = form.get("kind") === "read" ? "personal-read-tokens" : writePath;
    const issued = await when(api("POST", "/api/v1/workspaces/" + workspace + "/repositories/" + repository.repository_id + "/" + path, { ttl_seconds: ttlSeconds(form.get("days")) }));
    shown.replaceChildren(secret("Token", issued.bearer));
    await reset();
  })), listing);
}

async function grantsTab(workspace, repository) {
  const base = "/api/v1/workspaces/" + workspace + "/repositories/" + repository.repository_id + "/grants";
  const members = await when(api("GET", "/api/v1/workspaces/" + workspace + "/members"));
  const names = Object.fromEntries(members.members.map((m) => [m.user_id, m.display_name]));
  const listing = pagedTable(["Quem", "Papel", "Desde", ""], async (cursor) => {
    const suffix = cursor ? "&after_grant_id=" + encodeURIComponent(cursor) : "";
    const data = await api("GET", base + "?limit=50" + suffix);
    return {
      rows: data.grants.map((g) => el("tr", {}, el("td", {}, names[g.user_id] || g.user_id), el("td", {}, g.role), el("td", {}, formatDate(g.granted_at)),
        el("td", {}, g.scim_mapping_id ? el("span", { class: "muted" }, "Gerenciado por SCIM") : el("button", { class: "danger", type: "button", onclick: async () => {
          await when(api("DELETE", base + "/" + g.user_id + "/" + g.role));
          go("#/w/" + workspace + "/r/" + repository.repository_id + "/grants");
        } }, "Revogar")))),
      more: data.has_more,
      cursor: data.next_cursor,
    };
  });
  try {
    await listing.load();
  } catch (error) {
    return el("div", { class: "panel muted" }, error.status === 403 ? "Só owners e administradores do workspace gerenciam acesso." : error.message);
  }
  const people = members.members.map((m) => m.user_id);
  const label = (id) => (names[id] || id);
  const who = el("select", { name: "user", id: "user" }, people.map((id) => el("option", { value: id }, label(id))));
  return el("div", {}, el("div", { class: "panel" }, listing.node),
    el("div", { class: "panel" }, el("h2", {}, "Conceder"), form("Conceder", [el("div", { class: "row" }, el("div", {}, field("Membro", who)), el("div", {}, field("Papel", select("role", ["reader", "publisher"], "reader"))))], async (form) => {
      await when(api("PUT", base + "/" + form.get("user") + "/" + form.get("role")));
      go("#/w/" + workspace + "/r/" + repository.repository_id + "/grants");
    })));
}

async function ciTab(workspace, repository) {
  const nodes = [];
  const accounts = await api("GET", "/api/v1/workspaces/" + workspace + "/service-accounts").catch(() => null);
  if (!accounts) return el("div", { class: "panel muted" }, "Só owners e administradores do workspace configuram CI.");
  const active = accounts.service_accounts.filter((a) => a.status === "active");
  const pick = () => el("select", { name: "account", id: "account" }, active.map((a) => el("option", { value: a.user_id }, a.description)));
  const shown = el("div");
  nodes.push(shown, el("div", { class: "panel" }, el("h2", {}, "Token estático de conta de serviço"), el("p", { class: "muted" }, "A conta precisa de grant neste repositório (aba Acesso)."), form("Gerar", [el("div", { class: "row" }, el("div", {}, field("Conta", pick())), el("div", {}, field("Tipo", select("kind", ["read", WRITE_KINDS[repository.format]], WRITE_KINDS[repository.format]))), el("div", {}, field("Dias", input("days", { type: "number", min: "1", max: "30", value: "30" }))))], async (form) => {
    const issued = await when(api("POST", "/api/v1/workspaces/" + workspace + "/service-accounts/" + form.get("account") + "/tokens", { repository_id: repository.repository_id, kind: form.get("kind"), ttl_seconds: ttlSeconds(form.get("days")) }));
    shown.replaceChildren(secret("Token da conta de serviço", issued.bearer));
  })));
  const publishersPath = "/api/v1/workspaces/" + workspace + "/repositories/" + repository.repository_id + "/trusted-publishers";
  const publishers = await api("GET", publishersPath).catch(() => null);
  if (publishers) {
    const rows = publishers.trusted_publishers.map((p) => el("tr", {}, el("td", {}, p.repository), el("td", {}, el("code", {}, p.ref)), el("td", {}, p.environment || "—"), el("td", {}, p.repository_id || "fixado no primeiro uso"),
      el("td", {}, el("button", { class: "danger", type: "button", onclick: async () => {
        await when(api("DELETE", publishersPath + "/" + p.publisher_id));
        go("#/w/" + workspace + "/r/" + repository.repository_id + "/ci");
      } }, "Revogar"))));
    nodes.push(el("div", { class: "panel" }, el("h2", {}, "GitHub Actions (sem segredo)"), table(["Repositório", "Ref", "Environment", "ID GitHub", ""], rows),
      form("Adicionar", [el("div", { class: "row" }, el("div", {}, field("Conta de serviço", pick())), el("div", {}, field("Repositório (dono/nome)", input("repository", { required: true }))), el("div", {}, field("Ref", input("ref", { required: true, value: "refs/heads/main" }))), el("div", {}, field("Environment (opcional)", input("environment"))))], async (form) => {
        await when(api("POST", publishersPath, { service_account_id: form.get("account"), repository: form.get("repository"), ref: form.get("ref"), environment: form.get("environment") || "" }));
        go("#/w/" + workspace + "/r/" + repository.repository_id + "/ci");
      }), el("p", { class: "muted" }, "No workflow: permissions id-token: write; troque o token OIDC (audiência " + location.origin + ") em POST /api/v1/trusted-publishing/github/exchange.")));
  }
  return el("div", {}, nodes);
}

async function visibilityTab(workspace, repository) {
  const current = await findScopedItem("/api/v1/workspaces", "workspace", workspace);
  const hash = location.hash;
  const settings = panel("Visibilidade do repositório",
    el("p", {}, "Visibilidade atual: ", el("strong", {}, VISIBILITY[repository.visibility] || repository.visibility)));
  if (repository.format !== "generic") {
    settings.append(el("p", { class: "muted" }, "Este formato só admite repositórios privados."));
    return settings;
  }
  if (current?.role !== "owner") {
    settings.append(el("p", { class: "muted" }, "Só o owner do workspace pode alterar a visibilidade."));
    return settings;
  }
  settings.append(form("Salvar visibilidade", [
    field("Nova visibilidade", labeledSelect("visibility", VISIBILITY, repository.visibility)),
    el("p", { class: "muted" }, "A mudança depende da política da instalação. Arquivos genéricos publicados podem ficar disponíveis sem autenticação."),
  ], async (data) => {
    const visibility = data.get("visibility");
    const confirmPublic = visibility !== "private";
    if (confirmPublic && !confirm("Confirmar visibilidade pública de " + repository.display_name + " (" + VISIBILITY[visibility] + ")?")) {
      return;
    }
    const path = "/api/v1/workspaces/" + workspace + "/repositories/" + repository.repository_id + "/visibility";
    await when(api("PATCH", path, { visibility, confirm_public: confirmPublic }));
    toast("Visibilidade atualizada.");
    if (location.hash === hash) go(hash);
  }));
  return settings;
}

async function reviewsTab(workspace, repository, cursor, hash = "#/w/" + workspace + "/r/" + repository.repository_id + "/reviews") {
  const activeHash = location.hash;
  const oci = repository.format === "oci";
  const repoPath = "/api/v1/workspaces/" + workspace + "/repositories/" + repository.repository_id;
  const base = oci ? repoPath : repoPath + "/" + repository.format;
  const policyPath = base + (oci ? "/oci-review-policy" : "/review-policy");
  const queuePath = base + (oci ? "/oci-reviews" : "/reviews");
  const unavailable = "A revisão para este formato está indisponível nesta instalação.";
  const canReview = oci ? "Só owners e administradores podem revisar imagens OCI." : "A fila exige uma concessão explícita de revisor.";

  const queue = loadPanel("Envios pendentes", async () => {
    const data = await api("GET", oci ? queuePath : cursorPath(queuePath, "after_reservation_id", cursor));
    const rows = data.reviews.map((item) => {
      const id = oci ? item.review_id : item.reservation_id;
      const path = queuePath + "/" + encodeURIComponent(id);
      const name = oci ? item.image + (item.tag ? ":" + item.tag : "") : item.name + "@" + item.version;
      const publisher = oci ? item.submitted_by : item.publisher_id;
      const decide = async (action, payload) => {
        await api("POST", path + "/" + action, payload);
        if (action === "approve") {
          toast(oci ? "Envio aprovado e publicado." : "Aprovação registrada. A publicação segue pelo cliente do publicador.");
        } else {
          toast("Envio rejeitado.");
        }
        if (location.hash === activeHash) go(hash);
      };
      const reject = oci
        ? actionButton("Rejeitar", async () => {
          if (confirm("Rejeitar " + name + "?")) await decide("reject");
        }, "danger")
        : form("Rejeitar", [field("Motivo da rejeição", input("reason-" + id, { required: true, maxlength: "1000" }))], async (data) => {
          const reason = data.get("reason-" + id).trim();
          if (!reason || new TextEncoder().encode(reason).length > 1000) {
            throw new Error("Informe um motivo de até 1000 bytes.");
          }
          await when(decide("reject", { reason }));
        }, "danger");
      return el("tr", {}, el("td", {}, name, oci && el("div", {}, el("code", {}, item.digest))),
        el("td", {}, el("code", {}, publisher), oci && el("div", {}, formatDate(item.submitted_at))),
        el("td", {}, el("a", { href: path + (oci ? "/manifest" : "/archive") }, oci ? "Baixar manifesto" : "Baixar arquivo")),
        el("td", {}, publisher === state.session.user_id ? "Seu envio" : [
          actionButton("Aprovar", async () => {
            if (confirm("Aprovar " + name + " para publicação?")) await decide("approve");
          }, ""),
          reject,
        ]));
    });
    return panel("Envios pendentes",
      !oci && rows.length && el("p", { class: "muted" }, "Após a aprovação, o publicador deve concluir a publicação pelo próprio cliente."),
      rows.length ? table(["Envio", "Publicador", "Conteúdo", "Decisão"], rows)
        : el("p", { class: "muted" }, "Nenhum envio pendente nesta página."),
      !oci && pageLinks(hash, cursor, data.next_cursor));
  }, canReview, unavailable);

  const policy = loadPanel("Política de revisão", async () => {
    const policy = await api("GET", policyPath);
    const settings = panel("Política de revisão", el("p", {}, "Revisão humana: ", policy.required ? "ligada" : "desligada"),
      el("p", { class: "muted" }, "Desligar a revisão não aprova os envios pendentes."),
      actionButton(policy.required ? "Desligar revisão" : "Ligar revisão", async () => {
        await revisionedWrite("PUT", policyPath, { required: !policy.required }, { expected_revision: policy.revision });
        toast("Política de revisão atualizada.");
        if (location.hash === activeHash) go(activeHash);
      }));
    if (!oci) {
      const current = await findScopedItem("/api/v1/workspaces", "workspace", workspace);
      if (current?.role === "owner") {
        settings.append(await loadPanel("Concessões de revisor", async () => {
          const { members } = await api("GET", "/api/v1/workspaces/" + workspace + "/members");
          const people = members.filter((member) => !member.service_account);
          const picker = el("select", { name: "reviewer", id: "reviewer" }, people.map((member) =>
            el("option", { value: member.user_id }, member.display_name + (member.login_name ? " (" + member.login_name + ")" : ""))));
          return el("section", {}, el("h2", {}, "Concessões de revisor"),
            el("p", { class: "muted" }, "A concessão de revisão é independente do acesso de leitura e de publicação."),
            el("p", {}, el("a", { href: workspaceToolLink(workspace, "review", repository) }, "Link para a fila de revisão")),
            people.length ? form("Aplicar concessão", [
              field("Membro", picker),
              field("Ação", labeledSelect("reviewer_action", { PUT: "Conceder revisão", DELETE: "Revogar revisão" }, "PUT")),
            ], async (data) => {
              const method = data.get("reviewer_action");
              await when(api(method, base + "/reviewers/" + encodeURIComponent(data.get("reviewer"))));
              toast(method === "PUT" ? "Revisão concedida." : "Revisão revogada.");
              if (location.hash === activeHash) go(activeHash);
            }) : el("p", { class: "muted" }, "Nenhum membro elegível."));
        }));
      }
    }
    return settings;
  }, "Só owners e administradores do workspace gerenciam a política.", unavailable);
  return el("div", {}, await Promise.all([queue, policy]));
}

async function ociOperationsTab(workspace, repository) {
  const base = "/api/v1/workspaces/" + workspace + "/repositories/" + repository.repository_id;
  const hash = "#/w/" + workspace + "/r/" + repository.repository_id + "/oci";
  return loadPanel("Operações OCI", async () => {
    const policy = await api("GET", base + "/oci-policy");
    return el("div", {},
      panel("Tags imutáveis", el("p", {}, "Política atual: ", policy.immutable_tags ? "imutáveis" : "mutáveis"),
        actionButton(policy.immutable_tags ? "Permitir alteração de tags" : "Tornar tags imutáveis", async () => {
          await revisionedWrite("PUT", base + "/oci-policy", { immutable_tags: !policy.immutable_tags }, { expected_revision: policy.revision });
          toast("Política de tags atualizada.");
          if (location.hash === hash) go(hash);
        })),
      panel("Remover tag", form("Remover tag", [
        field("Imagem (caminho no repositório)", input("image", { required: true, placeholder: "equipe/imagem" })),
        field("Tag", input("tag", { required: true })),
      ], async (data) => {
        const image = data.get("image").trim();
        const tag = data.get("tag").trim();
        if (!image || !tag) throw new Error("Informe a imagem e a tag.");
        if (!confirm("Remover a tag " + image + ":" + tag + " de " + repository.display_name + "?")) return;
        await when(api("DELETE", base + "/oci-tags/" + encodeURIComponent(tag) + "?" + new URLSearchParams({ image })));
        toast("Tag removida.");
      })),
      panel("Remover manifesto", form("Remover manifesto", [
        field("Digest SHA-256", input("digest", { required: true, pattern: "sha256:[a-f0-9]{64}" })),
      ], async (data) => {
        const digest = data.get("digest");
        if (!/^sha256:[a-f0-9]{64}$/.test(digest)) throw new Error("Informe um digest SHA-256 válido.");
        if (!confirm("Remover o manifesto " + digest + " de " + repository.display_name + " e as tags associadas?")) return;
        const result = await when(api("DELETE", base + "/oci-manifests/" + digest));
        toast("Manifesto removido. Tags removidas: " + result.removed_tags + ".");
      })));
  }, "Só owners e administradores do workspace gerenciam OCI.", "As operações OCI estão indisponíveis nesta instalação.");
}

async function artifactsTab(workspace, repository, versionID, hash = "#/w/" + workspace + "/r/" + repository.repository_id + "/artifacts") {
  const base = "/api/v1/workspaces/" + workspace + "/repositories/" + repository.repository_id + "/artifacts";
  const uploadStatus = el("div", { role: "status" });
  const versionPanel = el("div", { "aria-live": "polite" });
  const versionField = uuidInput("version_id", { required: true, value: versionID || "" });
  const showVersion = (version) => {
    versionField.value = version.artifact_version_id;
    const rows = version.files.map((file) => {
      const link = el("span", { class: "download-link" });
      const action = actionButton("Gerar link temporário", async () => {
        const path = base + "/" + encodeURIComponent(version.artifact_version_id)
          + "/files/" + encodeURIComponent(file.artifact_file_id) + "/download-link";
        const ticket = await api("POST", path, {});
        const url = new URL(ticket.download_url);
        if (url.protocol !== "https:" || url.username || url.password || !url.pathname.startsWith("/api/v1/assets/")) {
          throw new Error("O servidor retornou um endereço de download inválido.");
        }
        link.replaceChildren(el("a", { href: url.href, rel: "noreferrer" }, "Baixar " + file.path),
          el("div", { class: "muted" }, "Expira em " + formatDate(ticket.expires_at)));
      });
      return el("tr", {}, el("td", {}, file.path), el("td", {}, file.size),
        el("td", {}, el("code", {}, file.sha256)), el("td", {}, action, link));
    });
    versionPanel.replaceChildren(panel(version.collection + " · " + version.version,
      el("p", {}, "ID da versão: ", el("code", {}, version.artifact_version_id)),
      table(["Arquivo", "Bytes", "SHA-256", "Download"], rows)));
  };
  if (versionID) {
    try {
      if (!UUID.test(versionID)) {
        throw new Error("Informe um ID de versão válido.");
      }
      showVersion(await api("GET", base + "/" + encodeURIComponent(versionID.toLowerCase())));
    } catch (error) {
      versionPanel.replaceChildren(panel("Versão publicada", el("p", { class: "error" }, error.message)));
    }
  }

  const publishField = uuidInput("publish_version_id", { required: true });
  const fileField = input("file", { type: "file", required: true });
  const pathField = input("artifact_path", { required: true });
  fileField.addEventListener("change", () => {
    if (!pathField.value && fileField.files.length) pathField.value = fileField.files[0].name;
  });
  const upload = form("Reservar envio", [
    el("div", { class: "row" },
      el("div", {}, field("Coleção", input("collection", { required: true }))),
      el("div", {}, field("Versão", input("version", { required: true }))),
      el("div", {}, field("Caminho no artefato", pathField))),
    field("Arquivo", fileField),
    field("SHA-256 (obrigatório acima de 64 MiB)", input("sha256", { pattern: "[a-f0-9]{64}" })),
  ], async (data) => {
    const file = data.get("file");
    let sha256 = data.get("sha256");
    if (!sha256) {
      if (file.size > 64 * 1024 ** 2) {
        throw new Error("Informe o SHA-256 para enviar este arquivo sem carregá-lo inteiro na memória.");
      }
      const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
      sha256 = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
    }
    const reservation = await when(api("POST", base + "/uploads", {
      collection: data.get("collection"), version: data.get("version"), path: data.get("artifact_path"),
      content_type: file.type || "application/octet-stream", size: file.size, sha256,
    }));
    upload.hidden = true;
    const discard = actionButton("Sair da reserva", () => {
      if (!confirm("Sair deste envio? A reserva continuará no servidor até expirar.")) return;
      uploadStatus.replaceChildren();
      upload.hidden = false;
    });
    const receive = actionButton("Enviar arquivo reservado", async () => {
      discard.disabled = true;
      try {
        const uploaded = await api("PUT", base + "/uploads/" + encodeURIComponent(reservation.upload_session_id), undefined, file, "application/octet-stream");
        publishField.value = uploaded.artifact_version_id;
        uploadStatus.replaceChildren(el("p", {}, "Arquivo enviado. ID da versão: ", el("code", {}, uploaded.artifact_version_id)));
        upload.hidden = false;
        pathField.value = "";
        fileField.value = "";
        upload.elements.sha256.value = "";
        fileField.focus();
      } finally {
        discard.disabled = false;
      }
    });
    uploadStatus.replaceChildren(
      el("p", {}, "Reserva ", el("code", {}, reservation.upload_session_id), " · expira em " + formatDate(reservation.expires_at)),
      el("p", {}, "Versão ", el("code", {}, reservation.artifact_version_id)),
      el("div", { class: "actions" }, receive, discard));
    receive.focus();
  });
  return el("div", {},
    panel("Consultar versão publicada",
      el("p", { class: "muted" }, "A consulta usa o ID da versão e requer acesso de leitura explícito."),
      form("Consultar versão", [field("ID da versão publicada", versionField)], (data) => {
        go(cursorPath(hash, "version_id", data.get("version_id").trim().toLowerCase()));
      })),
    versionPanel,
    panel("Enviar arquivo", el("p", { class: "muted" }, "Reserve um arquivo por vez. Envio e publicação exigem acesso de publicação e MFA recente."), upload, uploadStatus),
    panel("Publicar versão", form("Publicar versão", [field("ID da versão a publicar", publishField)], async (data) => {
      const id = data.get("publish_version_id").trim().toLowerCase();
      if (!confirm("Publicar a versão " + id + " de " + repository.display_name + "?")) return;
      const published = await when(api("POST", base + "/" + encodeURIComponent(id) + "/publish"));
      showVersion(published);
      toast("Versão publicada.");
    })));
}

async function accountPage() {
  const s = state.session;
  const passkeys = await when(api("GET", "/api/v1/auth/passkeys")).catch(() => ({ passkeys: [] }));
  const address = await api("GET", "/api/v1/account/email").catch(() => null);
  const rows = passkeys.passkeys.map((p) => el("tr", {}, el("td", {}, p.name), el("td", {}, formatDate(p.created_at)), el("td", {}, formatDate(p.last_used_at) || "nunca"),
    el("td", {}, el("button", { class: "danger", type: "button", onclick: async () => {
      if (!confirm("Remover a passkey " + p.name + "?")) return;
      await when(api("DELETE", "/api/v1/auth/passkeys/" + encodeURIComponent(p.passkey_id)));
      go("#/account");
    } }, "Remover"))));
  const totp = el("div");
  if (!s.has_totp && s.level === "standard") {
    totp.append(el("button", { type: "button", class: "secondary", onclick: async () => {
      const started = await when(api("POST", "/api/v1/auth/mfa/enrollment/start"));
      totp.replaceChildren(el("p", { class: "muted" }, "Adicione ao autenticador:"), el("code", { class: "secret" }, started.secret), form("Confirmar", [field("Código", input("code", { required: true }))], async (form) => {
        const done = await when(api("POST", "/api/v1/auth/mfa/enrollment/complete", { code: form.get("code") }));
        await loadSession();
        totp.replaceChildren(secret("Códigos de recuperação", done.recovery_codes.join("  ")));
      }));
    } }, "Cadastrar TOTP"));
  }
  return el("div", {}, pageHeading("Identidade", "Conta", "Gerencie seus métodos de entrada e recuperação."),
    el("div", { class: "panel" }, el("p", {}, el("strong", {}, s.display_name || ""), " ", s.login_name ? el("code", {}, s.login_name) : ""), el("p", { class: "muted" }, "TOTP: ", s.has_totp ? "cadastrado" : "não cadastrado", " · sessão: ", s.level, s.mfa_recent ? " (MFA recente)" : ""), totp),
    address ? emailPanel(address) : "",
    el("div", { class: "panel" }, el("h2", {}, "Passkeys"), table(["Nome", "Criada", "Último uso", ""], rows),
      state.methods && state.methods.passkeys && window.PublicKeyCredential ? form("Adicionar passkey", [field("Nome", input("name", { required: true, value: "Este dispositivo" }))], async (form) => {
        await passkeyRegister(form.get("name"));
        await loadSession();
        go("#/account");
      }) : el("p", { class: "muted" }, "Passkeys indisponíveis neste navegador ou nesta instalação.")));
}

function emailPanel(address) {
  const status = address.email ? [el("code", {}, address.email), " ", address.verified ? el("span", { class: "badge" }, "confirmado") : el("span", { class: "badge" }, "não confirmado")] : [el("span", { class: "muted" }, "nenhum")];
  const pending = address.pending_email ? el("p", { class: "muted" }, "Aguardando confirmação: ", el("code", {}, address.pending_email), ". Abra o link enviado para esse endereço.") : "";
  const change = address.delivery_enabled ? form("Enviar confirmação", [field("Novo e-mail", input("email", { type: "email", required: true, autocomplete: "email" }))], async (form) => {
    await when(api("PUT", "/api/v1/account/email", { email: form.get("email") }));
    toast("Enviamos um link de confirmação. O endereço só passa a valer depois de confirmado.");
    go("#/account");
  }) : el("p", { class: "muted" }, "O envio de e-mail não está configurado nesta instalação.");
  return el("div", { class: "panel" }, el("h2", {}, "E-mail"), el("p", {}, "Atual: ", status), el("p", { class: "muted" }, "Um e-mail confirmado permite pedir a recuperação da senha e receber avisos de segurança."), pending, change);
}

const EMAIL_HEALTH = { ok: "funcionando", failing: "há e-mails que não foram entregues", stalled: "há e-mails parados na fila há mais de 30 minutos" };
const EMAIL_TEMPLATES = { "registry.workspace-invitation": "convite", "registry.account-recovery": "recuperação", "registry.email-verification": "confirmação de e-mail", "registry.security-notice": "aviso de segurança" };

function emailAdminPanel(mail) {
  if (!mail.enabled) return el("div", { class: "panel" }, el("h2", {}, "E-mail"), el("p", { class: "muted" }, "Desligado. Links são entregues à mão."));
  const rows = mail.failures.map((f) => el("tr", {}, el("td", {}, EMAIL_TEMPLATES[f.template] || f.template), el("td", {}, f.recipient), el("td", {}, el("code", {}, f.error)), el("td", {}, String(f.attempts)), el("td", {}, formatDate(f.failed_at)),
    el("td", {}, el("button", { type: "button", class: "secondary", onclick: async () => {
      await when(api("POST", "/api/v1/admin/email/failures/" + encodeURIComponent(f.job_id) + "/resend"));
      toast("Reenvio na fila.");
      await refreshEmailAlert();
      go("#/admin");
    } }, "Reenviar"))));
  return el("div", { class: "panel" }, el("h2", {}, "E-mail"),
    el("p", {}, "Provedor ", el("code", {}, mail.provider), " · ", el("span", { class: mail.health === "ok" ? "badge" : "badge alert" }, EMAIL_HEALTH[mail.health] || mail.health), " · na fila: ", String(mail.pending), mail.oldest_pending_at ? " (mais antigo de " + formatDate(mail.oldest_pending_at) + ")" : ""),
    mail.failures.length ? [el("p", { class: "muted" }, "Corrija a causa (template, remetente, chave) antes de reenviar. Links de recuperação e confirmação podem ter expirado: nesse caso, gere um novo."), table(["Tipo", "Para", "Erro", "Tentativas", "Quando", ""], rows)] : el("p", { class: "muted" }, "Nenhuma falha."));
}

async function adminPage(tab, params) {
  if (!state.session.instance_admin) {
    return el("div", {}, pageHeading("Instalação", "Administração"), el("p", { class: "panel error" }, MESSAGES.forbidden));
  }
  const entries = [["settings", "Configurações"], ["quotas", "Quotas"], ["jobs", "Manutenção e tarefas"]];
  const page = el("div", {}, pageHeading("Instalação", "Administração", "Acompanhe a operação e defina as políticas desta instalação."),
    tabs("#/admin", tab || "settings", entries));
  if (tab === "quotas") {
    page.append(await adminQuotaPage(params));
  } else if (tab === "jobs") {
    page.append(await adminJobsPage(params));
  } else if (!tab || tab === "settings") {
    page.append(await adminSettings());
  } else {
    page.append(panel("Seção indisponível"));
  }
  return page;
}

async function adminSettings() {
  const policy = await when(api("GET", "/api/v1/admin/signup-policy"));
  const replication = await api("GET", "/api/v1/admin/replication").catch(() => null);
  const mail = await api("GET", "/api/v1/admin/email").catch(() => null);
  const visibility = await loadPanel("Política de visibilidade", async () => {
    const path = "/api/v1/admin/repository-visibility-policy";
    const policy = await api("GET", path);
    return panel("Política de visibilidade",
      el("p", {}, "Política atual: ", el("strong", {}, VISIBILITY_POLICIES[policy.policy])),
      el("p", { class: "muted" }, "A política limita novas mudanças de visibilidade. Repositórios existentes mantêm o nível atual."),
      form("Salvar política de visibilidade", [field("Níveis permitidos", labeledSelect("visibility_policy", VISIBILITY_POLICIES, policy.policy))], async (data) => {
        const hash = location.hash;
        await when(api("PUT", path, { policy: data.get("visibility_policy") }));
        toast("Política de visibilidade atualizada.");
        if (location.hash === hash) go(hash);
      }));
  });
  const recovery = el("div");
  const access = el("div", {}, visibility,
    el("div", { class: "panel" }, el("h2", {}, "Cadastro"),
      el("p", {}, "Política atual: ", el("strong", {}, policy.policy === "closed" ? "Fechado" : "Por convite")),
      el("button", { type: "button", class: "secondary", onclick: async () => {
        await when(api("PUT", "/api/v1/admin/signup-policy", { policy: policy.policy === "closed" ? "invitations" : "closed" }));
        go("#/admin");
      } }, policy.policy === "closed" ? "Permitir cadastro por convite" : "Fechar cadastro")));
  const operations = el("div", {}, mail ? emailAdminPanel(mail) : "",
    replication ? el("div", { class: "panel" }, el("h2", {}, "Replicação do banco"), replication.enabled ? el("p", {}, "Estado: ", el("strong", {}, replication.health), " · atraso ", String(replication.lag_seconds || 0), " s · último envio ", formatDate(replication.last_synced_at) || "—") : el("p", { class: "muted" }, "Desligada.")) : "",
    el("div", { class: "panel" }, el("h2", {}, "Recuperar uma conta"), recovery, form("Gerar link", [el("div", { class: "row" }, el("div", {}, field("ID do usuário", input("user", { required: true }))), el("div", {}, el("label", {}, input("reset_mfa", { type: "checkbox" }), " remover TOTP e passkeys")),
      state.methods && state.methods.email_recovery ? el("div", {}, el("label", {}, input("send_email", { type: "checkbox" }), " enviar ao e-mail confirmado da pessoa")) : "")], async (form) => {
      const issued = await when(api("POST", "/api/v1/admin/users/" + encodeURIComponent(form.get("user")) + "/recovery", { reset_mfa: form.get("reset_mfa") === "on", send_email: form.get("send_email") === "on" }));
      if (issued.emailed) {
        recovery.replaceChildren(el("p", {}, "Link enviado ao e-mail confirmado da pessoa. Vale uma vez, por 24 horas."));
        return;
      }
      recovery.replaceChildren(secret("Link de recuperação", location.origin + "/#/recover?token=" + encodeURIComponent(issued.token), "Entregue à pessoa por um canal seu. Vale uma vez, por 24 horas."));
    })));
  return el("div", { class: "admin-grid" }, access, operations);
}

async function adminQuotaPage(params) {
  const workspace = params.get("workspace_id");
  const repository = params.get("repository_id");
  const hash = "#/admin/quotas";
  const page = el("div", {},
    panel("Quota lógica de artefatos genéricos",
      el("p", { class: "muted" }, "Para editar a quota do workspace, deixe o ID do repositório em branco. Os limites valem para novos envios e não removem arquivos existentes."),
      form("Consultar quota", [
        field("ID do workspace", uuidInput("workspace_id", { required: true, value: workspace || "" })),
        field("ID do repositório genérico (opcional)", uuidInput("repository_id", { value: repository || "" })),
      ], (data) => {
        const target = new URLSearchParams({ workspace_id: data.get("workspace_id").trim().toLowerCase() });
        if (data.get("repository_id")) target.set("repository_id", data.get("repository_id").trim().toLowerCase());
        go(hash + "?" + target);
      })));
  if (!workspace) {
    return page;
  }
  if (!UUID.test(workspace) || (repository && !UUID.test(repository))) {
    page.append(panel("Limite", el("p", { class: "error" }, "Informe IDs válidos para consultar a quota.")));
    return page;
  }

  const base = "/api/v1/admin/workspaces/" + encodeURIComponent(workspace);
  const target = repository ? base + "/repositories/" + encodeURIComponent(repository) : base;
  const path = target + "/generic-logical-quota";
  const quota = loadPanel("Limite", async () => {
    const current = await api("GET", path);
    const activeHash = location.hash;
    const mode = labeledSelect("quota_mode", { unlimited: "Sem limite", limited: "Com limite" }, current.mode);
    const limit = input("limit_bytes", { inputmode: "numeric", pattern: "(0|[1-9][0-9]{0,18})", value: current.limit_bytes === undefined ? "" : jsonInteger(current.limit_bytes) });
    const limitField = el("div", {}, field("Limite em bytes", limit));
    const updateLimit = () => {
      const limited = mode.value === "limited";
      limitField.hidden = !limited;
      limit.disabled = !limited;
      limit.required = limited;
    };
    mode.addEventListener("change", updateLimit);
    updateLimit();
    return panel(repository ? "Limite do repositório" : "Limite do workspace",
      el("p", {}, "Limite atual: ", current.mode === "limited" ? jsonInteger(current.limit_bytes) + " bytes" : "sem limite"),
      form("Salvar quota", [field("Modo", mode), limitField], async (data) => {
        const mode = data.get("quota_mode");
        const integers = { expected_revision: current.revision };
        if (mode === "limited") integers.limit_bytes = data.get("limit_bytes");
        await when(revisionedWrite("PUT", path, { mode }, integers));
        toast("Quota atualizada.");
        if (location.hash === activeHash) go(activeHash);
      }));
  });
  const usage = loadPanel("Uso agregado do workspace", async () => {
    const data = await api("GET", base + "/generic-logical-usage");
    return panel("Uso agregado do workspace",
      el("p", {}, "Reservado: ", jsonInteger(data.reserved_bytes), " bytes · publicado: ", jsonInteger(data.published_bytes), " bytes"));
  });
  page.append(...await Promise.all([quota, usage]));
  return page;
}

async function adminJobsPage(params) {
  const recovery = params.get("queue") === "recovery";
  const cursor = params.get("after");
  const base = "/api/v1/admin/jobs";
  const hash = "#/admin/jobs" + (recovery ? "?queue=recovery" : "");
  const activeHash = location.hash;
  const title = recovery ? "Tarefas retidas após restauração" : "Tarefas com falha definitiva";
  const listing = await loadPanel(title, async () => {
    const { jobs, next_cursor: next } = await api("GET", cursorPath(base + (recovery ? "/recovery" : "/dead"), "after_job_id", cursor));
    const supportedKinds = recovery
      ? ["expire-generic-uploads", "expire-go-uploads", "expire-cargo-reservations"]
      : ["expire-generic-uploads"];
    const rows = jobs.map((job) => el("tr", {},
      el("td", {}, el("code", {}, job.job_id)), el("td", {}, job.kind),
      el("td", {}, job.attempts + " / " + job.max_attempts),
      el("td", {}, recovery ? job.previous_status : job.failure_code),
      el("td", {}, formatDate(job.updated_at)),
      el("td", {}, supportedKinds.includes(job.kind) ? actionButton(recovery ? "Liberar tarefa" : "Tentar novamente", async () => {
        const message = recovery
          ? "Confirma que verificou os destinos e as políticas antes de liberar " + job.job_id + "?"
          : "Recolocar a tarefa " + job.job_id + " na fila?";
        if (!confirm(message)) return;
        const path = base + "/" + encodeURIComponent(job.job_id) + (recovery ? "/release-recovery" : "/retry");
        const payload = recovery ? { confirm_destinations_and_policies: true } : {};
        await revisionedWrite("POST", path, payload, { expected_revision: job.revision });
        toast("Tarefa recolocada na fila.");
        if (location.hash === activeHash) go(hash);
      }) : "Sem ação disponível")));
    const pagination = el("div", { class: "actions" },
      cursor && el("a", { href: hash }, "Primeira página"),
      next && el("a", { href: hash + (recovery ? "&" : "?") + new URLSearchParams({ after: next }) }, "Próxima página"));
    return panel(title, rows.length
      ? table(["ID", "Tipo", "Tentativas", recovery ? "Estado anterior" : "Falha", "Atualização", ""], rows)
      : el("p", { class: "muted" }, "Nenhuma tarefa nesta página."), pagination);
  });
  return el("div", {}, el("nav", { "aria-label": "Filas de manutenção", class: "actions" },
    el("a", { href: "#/admin/jobs", "aria-current": !recovery && "page" }, "Falhas definitivas"),
    el("a", { href: "#/admin/jobs?queue=recovery", "aria-current": recovery && "page" }, "Após restauração")),
    listing,
    panel("Manutenção offline", el("p", { class: "muted" }, "A coleta física de objetos e as operações de backup e restauração são executadas pela CLI em uma janela de manutenção.")));
}

function invitePage(params) {
  const token = params.get("token") || "";
  const root = el("div", { class: "narrow" });
  const signedIn = state.session && (state.session.level === "standard" || state.session.level === "mfa");
  if (signedIn) {
    root.append(el("div", { class: "panel" }, el("h1", {}, "Convite"), el("p", {}, "Entrar no workspace com a conta atual?"), el("button", { type: "button", onclick: async () => {
      const joined = await when(api("POST", "/api/v1/invitations/accept", { token }));
      go("#/w/" + joined.workspace_id);
    } }, "Aceitar")));
    return root;
  }
  root.append(el("div", { class: "panel" }, el("h1", {}, "Criar conta"), form("Criar conta", [field("Login", input("login_name", { required: true, autocomplete: "username" })), field("Nome", input("display_name", { required: true })), field("Senha (15+ caracteres)", input("password", { type: "password", required: true, minlength: "15", autocomplete: "new-password" }))], async (form) => {
    await when(api("POST", "/api/v1/auth/invitations/redeem", { token, login_name: form.get("login_name"), display_name: form.get("display_name"), password: form.get("password") }));
    toast("Conta criada. Entre com seu login.");
    go("#/login");
  }), el("p", { class: "muted" }, "Já tem conta? ", el("a", { href: "#/login" }, "Entre"), " e abra o link de novo.")));
  return root;
}

function recoverPage(params) {
  const token = params.get("token") || "";
  return el("div", { class: "narrow" }, el("div", { class: "panel" }, el("h1", {}, "Recuperar acesso"), form("Definir", [field("Nova senha (15+ caracteres; deixe vazio se sua conta entra pelo Muira)", input("password", { type: "password", autocomplete: "new-password" }))], async (form) => {
    await when(api("POST", "/api/v1/auth/recovery", { token, password: form.get("password") || "" }));
    toast("Pronto. Entre de novo.");
    go("#/login");
  })));
}

function forgotPage() {
  const root = el("div", { class: "narrow" });
  const panel = el("div", { class: "panel" }, el("h1", {}, "Esqueci minha senha"), el("p", { class: "muted" }, "Informe seu login. Se a conta tiver e-mail confirmado, enviamos um link que vale por uma hora."),
    form("Enviar link", [field("Login", input("login_name", { required: true, autocomplete: "username" }))], async (form) => {
      await when(api("POST", "/api/v1/auth/recovery/request", { login_name: form.get("login_name") }));
      panel.replaceChildren(el("h1", {}, "Verifique seu e-mail"), el("p", {}, "Se a conta existir e tiver e-mail confirmado, o link chega em instantes. O segundo fator continua sendo pedido ao entrar."), el("p", {}, el("a", { href: "#/login" }, "Voltar")));
    }), el("p", { class: "muted" }, "Sem e-mail confirmado? Peça a um administrador do registry."));
  root.append(panel);
  return root;
}

// The address is confirmed only on click: mail scanners that open links
// cannot confirm it.
function verifyEmailPage(params) {
  const token = params.get("token") || "";
  const panel = el("div", { class: "panel" }, el("h1", {}, "Confirmar e-mail"), el("p", {}, "Confirmar que este endereço é seu?"), el("button", { type: "button", onclick: async () => {
    await when(api("POST", "/api/v1/auth/email/confirm", { token }));
    panel.replaceChildren(el("h1", {}, "E-mail confirmado"), el("p", {}, el("a", { href: "#/" }, "Continuar")));
  } }, "Confirmar"));
  return el("div", { class: "narrow" }, panel);
}

// ---------- router ----------

let renderRevision = 0;
let renderedPath;

document.getElementById("skip-link").addEventListener("click", (event) => {
  event.preventDefault();
  app.focus();
});

async function render() {
  const revision = ++renderRevision;
  const [path, query] = (location.hash.slice(1) || "/").split("?");
  const params = new URLSearchParams(query || "");
  const parts = path.split("/").filter(Boolean);
  app.setAttribute("aria-busy", "true");
  if (!state.methods) state.methods = await api("GET", "/api/v1/auth/methods").catch(() => ({ passkeys: false, muira: false }));
  if (state.session === null) await loadSession();
  const signedIn = state.session && (state.session.level === "standard" || state.session.level === "mfa");
  let page;
  try {
    if (parts[0] === "invite") page = invitePage(params);
    else if (parts[0] === "recover") page = recoverPage(params);
    else if (parts[0] === "verify-email") page = verifyEmailPage(params);
    else if (parts[0] === "forgot" && !signedIn) page = forgotPage();
    else if (!signedIn || parts[0] === "login") page = loginPage(params);
    else if (parts[0] === "account") page = await accountPage();
    else if (parts[0] === "admin") page = await adminPage(parts[1], params);
    else if (parts[0] === "w" && parts[2] === "r") page = await repositoryPage(parts[1], parts[3], parts[4], params);
    else if (parts[0] === "w") page = await workspacePage(parts[1], parts[2], params);
    else page = await workspacesPage();
  } catch (error) {
    page = el("section", { class: "panel status-panel error" }, el("h1", {}, "Não foi possível abrir esta página"),
      el("p", {}, error.message), actionButton("Tentar novamente", render));
  }
  if (revision === renderRevision) {
    app.replaceChildren(page);
    app.setAttribute("aria-busy", "false");
    const activeSection = parts[0] === "account" ? "account" : parts[0] === "admin" ? "admin" : "workspaces";
    for (const section of ["workspaces", "account", "admin"]) {
      const link = document.getElementById("nav-" + section);
      if (signedIn && section === activeSection) link.setAttribute("aria-current", "location");
      else link.removeAttribute("aria-current");
    }
    if (renderedPath !== undefined && renderedPath !== path) {
      const heading = app.querySelector("h1") || app;
      heading.setAttribute("tabindex", "-1");
      heading.focus({ preventScroll: true });
    }
    renderedPath = path;
  }
}

window.addEventListener("hashchange", render);
render();
