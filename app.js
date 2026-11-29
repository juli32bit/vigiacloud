/* VigiaCloud MVP: gestão de achados de segurança em nuvem. Dados em localStorage. */
"use strict";
const KEY = "vigiacloud.db.v1", SKEY = "vigiacloud.sess.v1";
const SEV = ["critica", "alta", "media", "baixa"];
const SEV_NOME = { critica: "Crítica", alta: "Alta", media: "Média", baixa: "Baixa" };
const SEV_PRAZO = { critica: 7, alta: 15, media: 30, baixa: 60 };
const STATUS = ["Aberto", "Em correção", "Corrigido", "Risco aceito", "Falso positivo"];
const FECHADOS = ["Corrigido", "Risco aceito", "Falso positivo"];
const MAP_SEV = { critical: "critica", high: "alta", medium: "media", low: "baixa", informational: "baixa" };

const CHECKS = {
  iam_root_mfa_enabled: ["Conta root sem MFA habilitado", "critica", "CIS 1.5"],
  s3_bucket_public_access: ["Bucket S3 com acesso público", "critica", "CIS 2.1.4"],
  iam_user_mfa_enabled_console_access: ["Usuário com acesso ao console sem MFA", "alta", "CIS 1.10"],
  cloudtrail_multi_region_enabled: ["CloudTrail não habilitado em todas as regiões", "alta", "CIS 3.1"],
  ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22: ["Security group libera SSH (22) para a internet", "alta", "CIS 5.2"],
  guardduty_is_enabled: ["GuardDuty desabilitado na região", "alta", "AWS FSBP GuardDuty.1"],
  iam_password_policy_minimum_length_14: ["Política de senha aceita menos de 14 caracteres", "media", "CIS 1.8"],
  s3_bucket_default_encryption: ["Bucket S3 sem criptografia padrão", "media", "CIS 2.1.1"],
  ec2_ebs_volume_encryption: ["Volume EBS sem criptografia", "media", "CIS 2.2.1"],
  iam_rotate_access_key_90_days: ["Chave de acesso sem rotação há mais de 90 dias", "media", "CIS 1.14"],
  vpc_flow_logs_enabled: ["VPC sem flow logs", "baixa", "CIS 3.9"],
  cloudwatch_log_metric_filter_root_usage: ["Sem alarme para uso da conta root", "baixa", "CIS 4.3"],
};

/* ---------- util ---------- */
const $ = (s, el = document) => el.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const uid = p => p + "_" + Math.random().toString(36).slice(2, 9);
const hoje = () => new Date().toISOString().slice(0, 10);
const addDias = (iso, n) => { const d = new Date(iso + "T12:00:00"); d.setDate(d.getDate() + n); return d.toISOString().slice(0, 10); };
const fmt = iso => iso ? new Date(iso.length > 10 ? iso : iso + "T12:00:00").toLocaleDateString("pt-BR") : "—";
const fmtH = iso => new Date(iso).toLocaleString("pt-BR", { dateStyle: "short", timeStyle: "short" });
const vencido = a => !FECHADOS.includes(a.status) && a.prazo < hoje();
function toast(msg) { let t = $(".toast"); if (!t) { t = document.createElement("div"); t.className = "toast"; document.body.append(t); } t.textContent = msg; t.classList.add("on"); clearTimeout(t._h); t._h = setTimeout(() => t.classList.remove("on"), 2600); }

/* ---------- dados ---------- */
let db = load();
function load() { try { const d = JSON.parse(localStorage.getItem(KEY)); if (d && d.achados) return d; } catch (e) {} return seed(); }
function save() { localStorage.setItem(KEY, JSON.stringify(db)); }
function audit(entidade, ref, acao, de, para) {
  db.auditoria.unshift({ id: uid("au"), usuario: sess().nome, entidade, ref, acao, de: de ?? "", para: para ?? "", data: new Date().toISOString() });
}
function seed() {
  const d = { clientes: [], contas: [], solicitacoes: [], varreduras: [], achados: [], evidencias: [], auditoria: [] };
  const c1 = { id: "cl_padaria", nome: "Padaria Pão Dourado Ltda (fictícia)", cnpj: "00.000.000/0001-00", contato: "Marcos (gerente)", email: "ti@paodourado.exemplo", ativo: true };
  const c2 = { id: "cl_clinica", nome: "Clínica Vida Plena (fictícia)", cnpj: "11.111.111/0001-11", contato: "Ana (TI terceirizada)", email: "suporte@vidaplena.exemplo", ativo: true };
  d.clientes.push(c1, c2);
  const k1 = { id: "ct_pd_prod", clienteId: c1.id, provedor: "AWS", conta: "111122223333", ambiente: "Produção" };
  const k2 = { id: "ct_vp_prod", clienteId: c2.id, provedor: "AWS", conta: "444455556666", ambiente: "Produção" };
  d.contas.push(k1, k2);
  const t = hoje();
  const v1 = { id: "vr_1", contaId: k1.id, ferramenta: "Prowler", data: addDias(t, -20), total: 7 };
  const v2 = { id: "vr_2", contaId: k2.id, ferramenta: "Prowler", data: addDias(t, -9), total: 6 };
  d.varreduras.push(v1, v2);
  const mk = (conta, v, check, recurso, regiao, status, diasAtras) => {
    const [titulo, sev, cis] = CHECKS[check];
    const primeira = addDias(t, -diasAtras);
    d.achados.push({ id: uid("ac"), contaId: conta.id, checkId: check, titulo, severidade: sev, cis, recurso, regiao, status, prazo: addDias(primeira, SEV_PRAZO[sev]), primeira, ultima: v.data, varreduraId: v.id });
  };
  mk(k1, v1, "iam_root_mfa_enabled", "arn:aws:iam::111122223333:root", "global", "Aberto", 20);
  mk(k1, v1, "s3_bucket_public_access", "s3://paodourado-cardapio", "sa-east-1", "Em correção", 20);
  mk(k1, v1, "ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22", "sg-0a1b2c3d", "sa-east-1", "Corrigido", 20);
  mk(k1, v1, "iam_password_policy_minimum_length_14", "password-policy", "global", "Aberto", 20);
  mk(k1, v1, "s3_bucket_default_encryption", "s3://paodourado-backups", "sa-east-1", "Aberto", 20);
  mk(k1, v1, "vpc_flow_logs_enabled", "vpc-0f12ab", "sa-east-1", "Risco aceito", 20);
  mk(k1, v1, "cloudtrail_multi_region_enabled", "trail-principal", "global", "Aberto", 20);
  mk(k2, v2, "iam_user_mfa_enabled_console_access", "iam-user/recepcao", "global", "Aberto", 9);
  mk(k2, v2, "guardduty_is_enabled", "guardduty", "sa-east-1", "Aberto", 9);
  mk(k2, v2, "ec2_ebs_volume_encryption", "vol-09ab77", "sa-east-1", "Em correção", 9);
  mk(k2, v2, "iam_rotate_access_key_90_days", "iam-user/backup-bot", "global", "Aberto", 9);
  mk(k2, v2, "cloudwatch_log_metric_filter_root_usage", "cloudwatch", "sa-east-1", "Aberto", 9);
  mk(k2, v2, "s3_bucket_public_access", "s3://vidaplena-site", "sa-east-1", "Falso positivo", 9);
  d.solicitacoes.push({ id: "so_1", clienteId: c2.id, escopo: "Reavaliação da conta de produção após correções", data: addDias(t, 5), status: "Nova", criado: new Date().toISOString() });
  d.auditoria.push({ id: uid("au"), usuario: "Sistema", entidade: "Base", ref: "", acao: "Dados de demonstração criados", de: "", para: "", data: new Date().toISOString() });
  return d;
}

/* ---------- sessão e permissões ---------- */
function sess() { try { return JSON.parse(localStorage.getItem(SKEY)) || null; } catch (e) { return null; } }
const isConsultora = () => sess()?.perfil === "consultora";
const meuCliente = () => isConsultora() ? null : sess()?.clienteId;
const contaDe = id => db.contas.find(c => c.id === id);
const clienteDe = id => db.clientes.find(c => c.id === id);
const clienteDoAchado = a => clienteDe(contaDe(a.contaId)?.clienteId);
function visiveis() { // RNF02: isolamento entre clientes
  const cid = meuCliente();
  return db.achados.filter(a => !cid || contaDe(a.contaId)?.clienteId === cid);
}
function podeVer(a) { const cid = meuCliente(); return !cid || contaDe(a.contaId)?.clienteId === cid; }

/* ---------- layout ---------- */
const ICON = {
  painel: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>',
  achados: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2 4 5v6c0 5 3.4 9.2 8 11 4.6-1.8 8-6 8-11V5z"/><path d="M12 8v5M12 16h.01"/></svg>',
  importar: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 3v12m0 0-4-4m4 4 4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>',
  clientes: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="9" cy="8" r="3.5"/><path d="M2.5 20c.8-3.5 3.4-5.5 6.5-5.5s5.7 2 6.5 5.5M16 4.5a3.5 3.5 0 0 1 0 7M21.5 20c-.5-2.6-2-4.4-4-5.1"/></svg>',
  solic: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 4h16v12H8l-4 4z"/></svg>',
  rel: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M6 2h9l5 5v15H6z"/><path d="M14 2v6h6M9 13h6M9 17h6"/></svg>',
  audit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
};
function shell(rota, html) {
  const s = sess();
  const itens = [["#/", "painel", "Painel"], ["#/achados", "achados", "Achados"]];
  if (isConsultora()) itens.push(["#/importar", "importar", "Importar varredura"], ["#/clientes", "clientes", "Clientes e contas"]);
  itens.push(["#/solicitacoes", "solic", isConsultora() ? "Solicitações" : "Solicitar avaliação"], ["#/relatorio", "rel", "Relatório"]);
  if (isConsultora()) itens.push(["#/auditoria", "audit", "Auditoria"]);
  const novas = db.solicitacoes.filter(x => x.status === "Nova").length;
  $("#app").innerHTML = `<div class="shell">
    <aside class="side">
      <div class="brand"><svg viewBox="0 0 32 32"><path d="M16 2 4 7v8c0 7.5 5.1 13.3 12 15 6.9-1.7 12-7.5 12-15V7z" fill="currentColor"/><path d="m11 16 3.5 3.5L21.5 12" stroke="#0b1530" stroke-width="2.6" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>VigiaCloud</div>
      <nav>${itens.map(([h, i, n]) => `<a href="${h}" class="${rota === h ? "on" : ""}">${ICON[i]}${n}${i === "solic" && isConsultora() && novas ? ` <span class="sev critica" style="margin-left:auto">${novas}</span>` : ""}</a>`).join("")}</nav>
      <div class="who"><b>${esc(s.nome)}</b>${esc(s.papel)}<br><a href="#/sair" style="color:#93c5fd">Sair</a></div>
    </aside>
    <main class="main">${html}</main></div>`;
}

/* ---------- telas ---------- */
function telaLogin() {
  $("#app").innerHTML = $("#t-login").innerHTML;
  const sel = $("#perfil");
  sel.innerHTML = `<option value="consultora">Consultora (administradora)</option>` +
    db.clientes.filter(c => c.ativo).map(c => `<option value="${c.id}">Cliente: ${esc(c.nome)}</option>`).join("");
  const email = $('[name="email"]');
  const sync = () => { email.value = sel.value === "consultora" ? "consultora@vigiacloud.app" : clienteDe(sel.value).email; };
  sel.onchange = sync; sync();
  $("#f-login").onsubmit = e => {
    e.preventDefault();
    const f = new FormData(e.target);
    if (!/^\d{6}$/.test(f.get("totp"))) return toast("Informe o código de 6 dígitos.");
    const v = f.get("perfil");
    const s = v === "consultora"
      ? { perfil: "consultora", nome: "Julia M. P. dos Reis", papel: "Consultora" }
      : { perfil: "cliente", clienteId: v, nome: clienteDe(v).contato, papel: clienteDe(v).nome };
    localStorage.setItem(SKEY, JSON.stringify(s));
    location.hash = "#/";
  };
}

function telaPainel() {
  const ac = visiveis();
  const abertos = ac.filter(a => !FECHADOS.includes(a.status));
  const por = s => abertos.filter(a => a.severidade === s).length;
  const venc = abertos.filter(vencido).length;
  const corr = ac.filter(a => a.status === "Corrigido").length;
  const pct = ac.length ? Math.round(100 * ac.filter(a => FECHADOS.includes(a.status)).length / ac.length) : 0;
  const max = Math.max(1, ...SEV.map(por));
  const clientes = isConsultora() ? db.clientes : [clienteDe(meuCliente())];
  const linhas = clientes.map(c => {
    const a = ac.filter(x => contaDe(x.contaId)?.clienteId === c.id);
    const ab = a.filter(x => !FECHADOS.includes(x.status));
    const ult = db.varreduras.filter(v => contaDe(v.contaId)?.clienteId === c.id).map(v => v.data).sort().pop();
    return `<tr><td><b>${esc(c.nome)}</b></td><td>${ab.filter(x => x.severidade === "critica").length}</td><td>${ab.filter(x => x.severidade === "alta").length}</td><td>${ab.length}</td><td class="${ab.some(vencido) ? "late" : ""}">${ab.filter(vencido).length}</td><td>${fmt(ult)}</td></tr>`;
  }).join("");
  const urg = abertos.filter(a => a.severidade === "critica" || a.severidade === "alta").sort((a, b) => a.prazo.localeCompare(b.prazo)).slice(0, 5);
  shell("#/", `
    <div class="top"><div><h1>Painel de segurança</h1><div class="muted">${isConsultora() ? "Todos os clientes" : esc(clienteDe(meuCliente()).nome)} · atualizado em ${fmt(hoje())}</div></div>
      <div class="row noprint">${isConsultora() ? '<a class="btn primary" href="#/importar">Importar varredura</a>' : '<a class="btn primary" href="#/solicitacoes">Solicitar nova avaliação</a>'}</div></div>
    <div class="grid kpis">
      <div class="card kpi crit"><span class="n">${por("critica")}</span><span class="l">Críticos abertos</span></div>
      <div class="card kpi high"><span class="n">${por("alta")}</span><span class="l">Altos abertos</span></div>
      <div class="card kpi med"><span class="n">${por("media")}</span><span class="l">Médios abertos</span></div>
      <div class="card kpi low"><span class="n">${por("baixa")}</span><span class="l">Baixos abertos</span></div>
      <div class="card kpi ${venc ? "crit" : "ok"}"><span class="n">${venc}</span><span class="l">Com prazo vencido</span></div>
      <div class="card kpi ok"><span class="n">${pct}%</span><span class="l">Resolvidos (${corr} corrigidos)</span></div>
    </div>
    <div class="grid two">
      <div class="card"><h2>Abertos por severidade</h2>
        ${SEV.map(s => `<div class="bar"><span>${SEV_NOME[s]}</span><span class="track"><i style="width:${100 * por(s) / max}%;background:var(--${{ critica: "crit", alta: "high", media: "med", baixa: "low" }[s]})"></i></span><span>${por(s)}</span></div>`).join("")}
      </div>
      <div class="card"><h2>Prioridades da semana</h2>
        ${urg.length ? `<table><tbody>${urg.map(a => `<tr class="click" data-go="#/achado/${a.id}"><td><span class="sev ${a.severidade}">${SEV_NOME[a.severidade]}</span></td><td>${esc(a.titulo)}<br><small class="muted">${esc(clienteDoAchado(a).nome)}</small></td><td class="${vencido(a) ? "late" : ""}">${fmt(a.prazo)}</td></tr>`).join("")}</tbody></table>` : '<div class="empty">Nenhum achado crítico ou alto em aberto.</div>'}
      </div>
    </div>
    <div class="card"><h2>${isConsultora() ? "Situação por cliente" : "Resumo"}</h2>
      <table><thead><tr><th>Cliente</th><th>Críticos</th><th>Altos</th><th>Abertos</th><th>Vencidos</th><th>Última varredura</th></tr></thead><tbody>${linhas}</tbody></table>
    </div>`);
}

let filtro = { q: "", cliente: "", sev: "", status: "abertos" };
function telaAchados() {
  const lista = visiveis().filter(a => {
    if (isConsultora() && filtro.cliente && contaDe(a.contaId)?.clienteId !== filtro.cliente) return false;
    if (filtro.sev && a.severidade !== filtro.sev) return false;
    if (filtro.status === "abertos" && FECHADOS.includes(a.status)) return false;
    if (filtro.status === "vencidos" && !vencido(a)) return false;
    if (filtro.status && !["abertos", "vencidos"].includes(filtro.status) && a.status !== filtro.status) return false;
    const q = filtro.q.toLowerCase();
    return !q || (a.titulo + a.recurso + a.checkId + a.cis).toLowerCase().includes(q);
  }).sort((a, b) => SEV.indexOf(a.severidade) - SEV.indexOf(b.severidade) || a.prazo.localeCompare(b.prazo));
  shell("#/achados", `
    <div class="top"><div><h1>Achados</h1><div class="muted">${lista.length} de ${visiveis().length} achados</div></div></div>
    <div class="card">
      <div class="filters noprint">
        <input id="fq" placeholder="Buscar por título, recurso, controle CIS..." value="${esc(filtro.q)}">
        ${isConsultora() ? `<select id="fc"><option value="">Todos os clientes</option>${db.clientes.map(c => `<option value="${c.id}" ${filtro.cliente === c.id ? "selected" : ""}>${esc(c.nome)}</option>`).join("")}</select>` : "<span></span>"}
        <select id="fs"><option value="">Todas as severidades</option>${SEV.map(s => `<option value="${s}" ${filtro.sev === s ? "selected" : ""}>${SEV_NOME[s]}</option>`).join("")}</select>
        <select id="ft"><option value="">Todos os status</option><option value="abertos" ${filtro.status === "abertos" ? "selected" : ""}>Somente abertos</option><option value="vencidos" ${filtro.status === "vencidos" ? "selected" : ""}>Prazo vencido</option>${STATUS.map(s => `<option ${filtro.status === s ? "selected" : ""}>${s}</option>`).join("")}</select>
      </div>
      ${lista.length ? `<table style="margin-top:12px"><thead><tr><th>Severidade</th><th>Achado</th>${isConsultora() ? "<th>Cliente</th>" : ""}<th>Recurso</th><th>Status</th><th>Prazo</th></tr></thead><tbody>
        ${lista.map(a => `<tr class="click" data-go="#/achado/${a.id}"><td><span class="sev ${a.severidade}">${SEV_NOME[a.severidade]}</span></td><td><b>${esc(a.titulo)}</b><br><small class="muted">${esc(a.cis)}</small></td>${isConsultora() ? `<td>${esc(clienteDoAchado(a).nome)}</td>` : ""}<td><code>${esc(a.recurso)}</code></td><td><span class="st ${esc(a.status)}">${esc(a.status)}</span></td><td class="${vencido(a) ? "late" : ""}">${fmt(a.prazo)}${vencido(a) ? "<br><small>vencido</small>" : ""}</td></tr>`).join("")}
      </tbody></table>` : '<div class="empty">Nenhum achado com esses filtros.</div>'}
    </div>`);
  const upd = () => { filtro = { q: $("#fq").value, cliente: $("#fc")?.value || "", sev: $("#fs").value, status: $("#ft").value }; telaAchados(); };
  $("#fq").oninput = () => { filtro.q = $("#fq").value; clearTimeout(window._q); window._q = setTimeout(() => { telaAchados(); const i = $("#fq"); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }, 250); };
  ["#fc", "#fs", "#ft"].forEach(s => $(s) && ($(s).onchange = upd));
}

function telaAchado(id) {
  const a = db.achados.find(x => x.id === id);
  if (!a || !podeVer(a)) return shell("#/achados", `<div class="card empty">Acesso negado ou achado inexistente.</div>`);
  const conta = contaDe(a.contaId), cli = clienteDe(conta.clienteId);
  const ev = db.evidencias.filter(e => e.achadoId === a.id);
  const hist = db.auditoria.filter(h => h.ref === a.id);
  const opcoes = isConsultora() ? STATUS : ["Aberto", "Em correção", "Corrigido"];
  shell("#/achados", `
    <div class="top"><div><a href="#/achados">← Achados</a><h1 style="margin-top:6px">${esc(a.titulo)}</h1><div class="muted">${esc(cli.nome)} · ${esc(conta.provedor)} ${esc(conta.conta)} (${esc(conta.ambiente)})</div></div>
      <div class="row"><span class="sev ${a.severidade}">${SEV_NOME[a.severidade]}</span><span class="st ${esc(a.status)}">${esc(a.status)}</span></div></div>
    <div class="grid two">
      <div class="card"><h2>Detalhes</h2>
        <table><tbody>
          <tr><th>Controle</th><td>${esc(a.cis)} · <code>${esc(a.checkId)}</code></td></tr>
          <tr><th>Recurso</th><td><code>${esc(a.recurso)}</code> · ${esc(a.regiao)}</td></tr>
          <tr><th>Primeira vez visto</th><td>${fmt(a.primeira)}</td></tr>
          <tr><th>Última varredura</th><td>${fmt(a.ultima)}</td></tr>
          <tr><th>Prazo</th><td class="${vencido(a) ? "late" : ""}">${fmt(a.prazo)}${vencido(a) ? " (vencido)" : ""}</td></tr>
        </tbody></table>
        <h2 style="margin-top:18px">Evidências e comentários</h2>
        ${ev.length ? `<ul class="timeline">${ev.map(e => `<li>${esc(e.texto)}${e.anexo ? `<br>📎 ${esc(e.anexo)}` : ""}<small>${esc(e.autor)} · ${fmtH(e.data)}</small></li>`).join("")}</ul>` : '<p class="muted">Nenhuma evidência ainda.</p>'}
      </div>
      <div class="card"><h2>Atualizar</h2>
        <form class="form" id="f-up">
          <div class="cols">
            <label>Status<select name="status">${opcoes.map(s => `<option ${a.status === s ? "selected" : ""}>${s}</option>`).join("")}</select></label>
            <label>Prazo<input type="date" name="prazo" value="${a.prazo}" ${isConsultora() ? "" : "disabled"}></label>
          </div>
          <label>Comentário ou evidência<textarea name="texto" placeholder="Ex.: MFA ativado no usuário root em 02/12, print anexado."></textarea></label>
          <label>Anexo (nome do arquivo de evidência)<input type="file" name="anexo"></label>
          <div class="row"><button class="btn primary">Salvar</button>${isConsultora() ? '<button type="button" class="btn danger" id="del">Excluir achado</button>' : ""}</div>
          <p class="hint">Para marcar como Corrigido é preciso registrar uma evidência. A próxima varredura confirma a correção.</p>
        </form>
        <h2 style="margin-top:18px">Histórico</h2>
        ${hist.length ? `<ul class="timeline">${hist.map(h => `<li>${esc(h.acao)}${h.de || h.para ? `: ${esc(h.de)} → <b>${esc(h.para)}</b>` : ""}<small>${esc(h.usuario)} · ${fmtH(h.data)}</small></li>`).join("")}</ul>` : '<p class="muted">Sem alterações registradas.</p>'}
      </div>
    </div>`);
  $("#f-up").onsubmit = e => {
    e.preventDefault();
    const f = new FormData(e.target);
    const st = f.get("status"), texto = f.get("texto").trim(), arq = f.get("anexo");
    const anexo = arq && arq.name ? arq.name : "";
    if (st === "Corrigido" && a.status !== "Corrigido" && !texto && !anexo) return toast("Registre uma evidência para marcar como Corrigido.");
    if (st !== a.status) { audit("Achado", a.id, "Status alterado", a.status, st); a.status = st; }
    const pz = f.get("prazo");
    if (isConsultora() && pz && pz !== a.prazo) { audit("Achado", a.id, "Prazo alterado", fmt(a.prazo), fmt(pz)); a.prazo = pz; }
    if (texto || anexo) { db.evidencias.push({ id: uid("ev"), achadoId: a.id, autor: sess().nome, texto: texto || "Evidência anexada", anexo, data: new Date().toISOString() }); audit("Achado", a.id, "Evidência registrada"); }
    save(); toast("Achado atualizado."); telaAchado(a.id);
  };
  const del = $("#del");
  if (del) del.onclick = () => { if (!confirm("Excluir este achado? A ação fica registrada na auditoria.")) return; audit("Achado", a.id, "Achado excluído", a.titulo, ""); db.achados = db.achados.filter(x => x.id !== a.id); save(); toast("Achado excluído."); location.hash = "#/achados"; };
}

/* importação (RF04, RF05, RF08) */
let pendente = null;
function parsePrecheck(texto) {
  let dados = JSON.parse(texto);
  if (!Array.isArray(dados)) dados = dados.findings || dados.Findings || [];
  return dados.map(r => ({
    checkId: r.CheckID || r.check_id || r.metadata?.event_code || "",
    titulo: r.CheckTitle || r.check_title || r.finding_info?.title || "",
    sevRaw: (r.Severity || r.severity || "").toString().toLowerCase(),
    status: (r.Status || r.status_code || r.status || "").toString().toUpperCase(),
    recurso: r.ResourceId || r.ResourceArn || r.resource_uid || r.resources?.[0]?.uid || "",
    regiao: r.Region || r.region || r.cloud?.region || "global",
  })).filter(r => r.checkId && r.status === "FAIL");
}
function analisar(contaId, falhas) {
  const doConta = db.achados.filter(a => a.contaId === contaId);
  const chave = x => x.checkId + "|" + x.recurso;
  const atuais = new Set(falhas.map(chave));
  const existentes = new Map(doConta.map(a => [chave(a), a]));
  const novos = falhas.filter(f => !existentes.has(chave(f)));
  const repetidos = falhas.filter(f => existentes.has(chave(f)));
  const resolvidos = doConta.filter(a => !FECHADOS.includes(a.status) && !atuais.has(chave(a)));
  return { novos, repetidos, resolvidos };
}
function telaImportar() {
  if (!isConsultora()) return (location.hash = "#/");
  shell("#/importar", `
    <div class="top"><div><h1>Importar varredura</h1><div class="muted">Arquivo JSON do Prowler (formato JSON clássico ou OCSF).</div></div></div>
    <div class="grid two">
      <div class="card form">
        <label>Conta de nuvem<select id="conta">${db.contas.map(c => `<option value="${c.id}">${esc(clienteDe(c.clienteId).nome)} · ${esc(c.provedor)} ${esc(c.conta)}</option>`).join("")}</select></label>
        <div class="drop"><p><b>Envie o arquivo de resultado</b></p><input type="file" id="arq" accept=".json,application/json"><p class="hint" style="margin-top:10px">Sem arquivo à mão? <a href="#" id="exemplo">Simular reteste com dados de exemplo</a> ou <a href="#" id="baixar">baixar um JSON de exemplo</a>.</p></div>
        <div id="prev"></div>
      </div>
      <div class="card"><h2>Varreduras anteriores</h2>
        <table><thead><tr><th>Data</th><th>Conta</th><th>Ferramenta</th><th>Falhas</th></tr></thead><tbody>
        ${db.varreduras.slice().sort((a, b) => b.data.localeCompare(a.data)).map(v => `<tr><td>${fmt(v.data)}</td><td>${esc(clienteDe(contaDe(v.contaId)?.clienteId)?.nome || "")}</td><td>${esc(v.ferramenta)}</td><td>${v.total}</td></tr>`).join("")}
        </tbody></table></div>
    </div>`);
  const mostrar = (falhas, origem) => {
    const contaId = $("#conta").value;
    const r = analisar(contaId, falhas);
    pendente = { contaId, falhas, r, origem };
    $("#prev").innerHTML = `<h2>Prévia da importação</h2>
      <div class="preview"><div class="pill"><b>${r.novos.length}</b>novos</div><div class="pill"><b>${r.repetidos.length}</b>já conhecidos</div><div class="pill"><b style="color:var(--ok)">${r.resolvidos.length}</b>resolvidos</div></div>
      ${r.resolvidos.length ? `<p class="hint" style="margin-top:8px">Serão fechados como Corrigido: ${r.resolvidos.map(a => esc(a.titulo)).join("; ")}</p>` : ""}
      <div class="row" style="margin-top:12px"><button class="btn primary" id="conf">Confirmar importação</button><button class="btn" id="canc">Cancelar</button></div>`;
    $("#conf").onclick = confirmar; $("#canc").onclick = () => { pendente = null; $("#prev").innerHTML = ""; };
  };
  $("#arq").onchange = async e => {
    const f = e.target.files[0]; if (!f) return;
    try { mostrar(parsePrecheck(await f.text()), f.name); } catch (err) { toast("Arquivo inválido: não é um JSON do Prowler."); }
  };
  $("#exemplo").onclick = e => { e.preventDefault(); mostrar(parsePrecheck(JSON.stringify(exemploReteste($("#conta").value))), "reteste-exemplo.json"); };
  $("#baixar").onclick = e => {
    e.preventDefault();
    const blob = new Blob([JSON.stringify(exemploReteste($("#conta").value), null, 2)], { type: "application/json" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "prowler-exemplo.json"; a.click();
  };
}
function exemploReteste(contaId) { // mantém metade dos abertos, resolve o resto e acrescenta um achado novo
  const conta = contaDe(contaId);
  const abertos = db.achados.filter(a => a.contaId === contaId && !FECHADOS.includes(a.status));
  const fica = abertos.filter((_, i) => i % 2 === 0);
  const sevEn = { critica: "critical", alta: "high", media: "medium", baixa: "low" };
  const out = fica.map(a => ({ CheckID: a.checkId, CheckTitle: a.titulo, Severity: sevEn[a.severidade], Status: "FAIL", ResourceId: a.recurso, Region: a.regiao, AccountId: conta.conta }));
  const novo = Object.keys(CHECKS).find(k => !db.achados.some(a => a.contaId === contaId && a.checkId === k));
  if (novo) out.push({ CheckID: novo, CheckTitle: CHECKS[novo][0], Severity: sevEn[CHECKS[novo][1]], Status: "FAIL", ResourceId: "recurso-novo-" + conta.conta.slice(-4), Region: "sa-east-1", AccountId: conta.conta });
  out.push({ CheckID: "iam_no_root_access_key", CheckTitle: "Root sem chave de acesso", Severity: "critical", Status: "PASS", ResourceId: "root", Region: "global", AccountId: conta.conta });
  return out;
}
function confirmar() {
  const { contaId, falhas, r, origem } = pendente; const t = hoje();
  const v = { id: uid("vr"), contaId, ferramenta: "Prowler", data: t, total: falhas.length, arquivo: origem };
  db.varreduras.push(v);
  r.novos.forEach(f => {
    const sev = MAP_SEV[f.sevRaw] || CHECKS[f.checkId]?.[1] || "media";
    const a = { id: uid("ac"), contaId, checkId: f.checkId, titulo: CHECKS[f.checkId]?.[0] || f.titulo, severidade: sev, cis: CHECKS[f.checkId]?.[2] || "—", recurso: f.recurso, regiao: f.regiao, status: "Aberto", prazo: addDias(t, SEV_PRAZO[sev]), primeira: t, ultima: t, varreduraId: v.id };
    db.achados.push(a); audit("Achado", a.id, "Criado pela importação", "", origem);
  });
  r.repetidos.forEach(f => { const a = db.achados.find(x => x.contaId === contaId && x.checkId === f.checkId && x.recurso === f.recurso); a.ultima = t; if (a.status === "Corrigido") { audit("Achado", a.id, "Reaberto pelo reteste", "Corrigido", "Aberto"); a.status = "Aberto"; } });
  r.resolvidos.forEach(a => { audit("Achado", a.id, "Confirmado pelo reteste", a.status, "Corrigido"); a.status = "Corrigido"; a.ultima = t; });
  audit("Varredura", v.id, "Varredura importada", "", `${r.novos.length} novos, ${r.resolvidos.length} resolvidos`);
  save(); pendente = null; toast(`Importado: ${r.novos.length} novos, ${r.resolvidos.length} resolvidos.`); location.hash = "#/achados"; filtro = { q: "", cliente: contaDe(contaId).clienteId, sev: "", status: "" };
}

/* clientes e contas (RF01, RF02) */
function telaClientes() {
  if (!isConsultora()) return (location.hash = "#/");
  shell("#/clientes", `
    <div class="top"><div><h1>Clientes e contas</h1><div class="muted">${db.clientes.length} clientes · ${db.contas.length} contas de nuvem</div></div><button class="btn primary" id="novo">Novo cliente</button></div>
    ${db.clientes.map(c => `<div class="card">
      <div class="top"><div><h2 style="margin:0">${esc(c.nome)} ${c.ativo ? "" : '<span class="st">Inativo</span>'}</h2><div class="muted">CNPJ ${esc(c.cnpj)} · ${esc(c.contato)} · ${esc(c.email)}</div></div>
      <div class="row"><button class="btn sm" data-ed="${c.id}">Editar</button><button class="btn sm" data-tg="${c.id}">${c.ativo ? "Inativar" : "Reativar"}</button><button class="btn sm" data-ct="${c.id}">+ Conta de nuvem</button></div></div>
      <table style="margin-top:10px"><thead><tr><th>Provedor</th><th>Conta</th><th>Ambiente</th><th>Achados abertos</th><th></th></tr></thead><tbody>
      ${db.contas.filter(k => k.clienteId === c.id).map(k => `<tr><td>${esc(k.provedor)}</td><td><code>${esc(k.conta)}</code></td><td>${esc(k.ambiente)}</td><td>${db.achados.filter(a => a.contaId === k.id && !FECHADOS.includes(a.status)).length}</td><td><button class="btn sm danger" data-rk="${k.id}">Remover</button></td></tr>`).join("") || '<tr><td colspan="5" class="muted">Nenhuma conta cadastrada.</td></tr>'}
      </tbody></table></div>`).join("")}
    <dialog id="dlg"><div class="card" id="dlgc"></div></dialog>`);
  const dlg = $("#dlg");
  const abrir = (html, onok) => { $("#dlgc").innerHTML = html; dlg.showModal(); $("#dlgc form").onsubmit = e => { e.preventDefault(); onok(new FormData(e.target)); dlg.close(); save(); telaClientes(); }; $("#dlgc [data-x]").onclick = () => dlg.close(); };
  const formCli = (c = {}) => `<form class="form"><h2>${c.id ? "Editar cliente" : "Novo cliente"}</h2>
    <label>Razão social<input name="nome" required value="${esc(c.nome)}"></label>
    <div class="cols"><label>CNPJ<input name="cnpj" required pattern="\\d{2}\\.\\d{3}\\.\\d{3}/\\d{4}-\\d{2}" placeholder="00.000.000/0000-00" value="${esc(c.cnpj)}"></label><label>Contato técnico<input name="contato" required value="${esc(c.contato)}"></label></div>
    <label>E-mail<input name="email" type="email" required value="${esc(c.email)}"></label>
    <div class="row"><button class="btn primary">Salvar</button><button type="button" class="btn" data-x>Cancelar</button></div></form>`;
  $("#novo").onclick = () => abrir(formCli(), f => { const c = { id: uid("cl"), ativo: true, ...Object.fromEntries(f) }; db.clientes.push(c); audit("Cliente", c.id, "Cliente cadastrado", "", c.nome); toast("Cliente cadastrado."); });
  document.querySelectorAll("[data-ed]").forEach(b => b.onclick = () => { const c = clienteDe(b.dataset.ed); abrir(formCli(c), f => { Object.assign(c, Object.fromEntries(f)); audit("Cliente", c.id, "Cliente editado", "", c.nome); toast("Cliente atualizado."); }); });
  document.querySelectorAll("[data-tg]").forEach(b => b.onclick = () => { const c = clienteDe(b.dataset.tg); c.ativo = !c.ativo; audit("Cliente", c.id, c.ativo ? "Cliente reativado" : "Cliente inativado", "", c.nome); save(); telaClientes(); });
  document.querySelectorAll("[data-ct]").forEach(b => b.onclick = () => abrir(`<form class="form"><h2>Nova conta de nuvem</h2>
    <div class="cols"><label>Provedor<select name="provedor"><option>AWS</option><option>Azure</option><option>GCP</option></select></label><label>Ambiente<select name="ambiente"><option>Produção</option><option>Homologação</option><option>Desenvolvimento</option></select></label></div>
    <label>Identificador da conta<input name="conta" required></label>
    <p class="hint">O cliente cria uma função somente leitura na própria conta. Nenhuma chave de acesso é guardada aqui.</p>
    <div class="row"><button class="btn primary">Salvar</button><button type="button" class="btn" data-x>Cancelar</button></div></form>`,
    f => { const k = { id: uid("ct"), clienteId: b.dataset.ct, ...Object.fromEntries(f) }; db.contas.push(k); audit("Conta", k.id, "Conta cadastrada", "", k.provedor + " " + k.conta); toast("Conta cadastrada."); }));
  document.querySelectorAll("[data-rk]").forEach(b => b.onclick = () => {
    const k = contaDe(b.dataset.rk);
    if (db.achados.some(a => a.contaId === k.id)) return toast("Conta com achados registrados não pode ser removida.");
    if (!confirm("Remover esta conta?")) return;
    db.contas = db.contas.filter(x => x.id !== k.id); audit("Conta", k.id, "Conta removida", k.conta, ""); save(); telaClientes();
  });
}

/* solicitações (RF03) */
function telaSolic() {
  const cid = meuCliente();
  const lista = db.solicitacoes.filter(s => !cid || s.clienteId === cid).sort((a, b) => b.criado.localeCompare(a.criado));
  shell("#/solicitacoes", `
    <div class="top"><div><h1>${isConsultora() ? "Solicitações de avaliação" : "Solicitar avaliação"}</h1></div></div>
    <div class="grid two">
      ${cid ? `<div class="card"><form class="form" id="f-so"><h2>Nova solicitação</h2>
        <label>Escopo<textarea name="escopo" required placeholder="Ex.: avaliação completa da conta de produção na AWS"></textarea></label>
        <label>Data desejada<input type="date" name="data" required min="${hoje()}" value="${addDias(hoje(), 7)}"></label>
        <button class="btn primary">Enviar solicitação</button></form></div>` : ""}
      <div class="card" ${cid ? "" : 'style="grid-column:1/-1"'}><h2>Solicitações</h2>
        ${lista.length ? `<table><thead><tr><th>Cliente</th><th>Escopo</th><th>Data desejada</th><th>Status</th>${isConsultora() ? "<th></th>" : ""}</tr></thead><tbody>
        ${lista.map(s => `<tr><td>${esc(clienteDe(s.clienteId).nome)}</td><td>${esc(s.escopo)}</td><td>${fmt(s.data)}</td><td><span class="st">${esc(s.status)}</span></td>${isConsultora() ? `<td>${s.status === "Nova" ? `<button class="btn sm primary" data-ap="${s.id}">Aprovar</button>` : ""}</td>` : ""}</tr>`).join("")}
        </tbody></table>` : '<div class="empty">Nenhuma solicitação.</div>'}
      </div></div>`);
  const f = $("#f-so");
  if (f) f.onsubmit = e => { e.preventDefault(); const d = new FormData(f); const s = { id: uid("so"), clienteId: cid, escopo: d.get("escopo"), data: d.get("data"), status: "Nova", criado: new Date().toISOString() }; db.solicitacoes.push(s); audit("Solicitação", s.id, "Solicitação enviada", "", s.escopo); save(); toast("Solicitação enviada. A consultora foi notificada."); telaSolic(); };
  document.querySelectorAll("[data-ap]").forEach(b => b.onclick = () => { const s = db.solicitacoes.find(x => x.id === b.dataset.ap); audit("Solicitação", s.id, "Solicitação aprovada", s.status, "Aprovada"); s.status = "Aprovada"; save(); toast("Escopo aprovado."); telaSolic(); });
}

/* relatório (RF10) */
function telaRel() {
  const cid = meuCliente() || new URLSearchParams(location.hash.split("?")[1]).get("c") || db.clientes[0].id;
  const c = clienteDe(cid);
  const ac = db.achados.filter(a => contaDe(a.contaId)?.clienteId === cid);
  const ab = ac.filter(a => !FECHADOS.includes(a.status)).sort((a, b) => SEV.indexOf(a.severidade) - SEV.indexOf(b.severidade));
  const fe = ac.filter(a => FECHADOS.includes(a.status));
  shell("#/relatorio", `
    <div class="top noprint"><div><h1>Relatório</h1></div><div class="row">${isConsultora() ? `<select id="rc" style="width:auto">${db.clientes.map(x => `<option value="${x.id}" ${x.id === cid ? "selected" : ""}>${esc(x.nome)}</option>`).join("")}</select>` : ""}<button class="btn primary" onclick="print()">Salvar em PDF</button></div></div>
    <div class="card report">
      <div class="brand big" style="font-size:20px">${ICON.achados.replace('stroke="currentColor"', 'stroke="#2563eb"')}VigiaCloud</div>
      <h1 style="margin-top:10px">Relatório de segurança em nuvem</h1>
      <p class="muted">${esc(c.nome)} · CNPJ ${esc(c.cnpj)} · emitido em ${fmt(hoje())}</p>
      <h2>1. Sumário executivo</h2>
      <p>Foram avaliadas ${db.contas.filter(k => k.clienteId === cid).length} conta(s) de nuvem. Há <b>${ab.length}</b> achado(s) em aberto, sendo <b>${ab.filter(a => a.severidade === "critica").length}</b> crítico(s) e <b>${ab.filter(a => a.severidade === "alta").length}</b> alto(s). ${ab.filter(vencido).length} estão com prazo vencido. Já foram resolvidos ${fe.length} achado(s).</p>
      <h2>2. Achados em aberto</h2>
      <table><thead><tr><th>Severidade</th><th>Achado</th><th>Recurso</th><th>Prazo</th></tr></thead><tbody>${ab.map(a => `<tr><td><span class="sev ${a.severidade}">${SEV_NOME[a.severidade]}</span></td><td>${esc(a.titulo)}<br><small class="muted">${esc(a.cis)}</small></td><td><code>${esc(a.recurso)}</code></td><td class="${vencido(a) ? "late" : ""}">${fmt(a.prazo)}</td></tr>`).join("") || '<tr><td colspan="4">Nenhum.</td></tr>'}</tbody></table>
      <h2 style="margin-top:16px">3. Achados encerrados</h2>
      <table><thead><tr><th>Achado</th><th>Situação</th><th>Última verificação</th></tr></thead><tbody>${fe.map(a => `<tr><td>${esc(a.titulo)}</td><td><span class="st ${esc(a.status)}">${esc(a.status)}</span></td><td>${fmt(a.ultima)}</td></tr>`).join("") || '<tr><td colspan="3">Nenhum.</td></tr>'}</tbody></table>
      <p class="hint" style="margin-top:14px">Referência: CIS Amazon Web Services Foundations Benchmark. Prazos: crítico 7 dias, alto 15, médio 30, baixo 60.</p>
    </div>`);
  const rc = $("#rc"); if (rc) rc.onchange = () => { location.hash = "#/relatorio?c=" + rc.value; };
}

function telaAudit() {
  if (!isConsultora()) return (location.hash = "#/");
  shell("#/auditoria", `<div class="top"><div><h1>Trilha de auditoria</h1><div class="muted">Toda alteração fica registrada com usuário, data e hora.</div></div><button class="btn danger noprint" id="reset">Restaurar dados de demonstração</button></div>
    <div class="card"><table><thead><tr><th>Data e hora</th><th>Usuário</th><th>Entidade</th><th>Ação</th><th>De → Para</th></tr></thead><tbody>
    ${db.auditoria.slice(0, 200).map(h => `<tr><td>${fmtH(h.data)}</td><td>${esc(h.usuario)}</td><td>${h.entidade === "Achado" && db.achados.some(a => a.id === h.ref) ? `<a href="#/achado/${h.ref}">Achado</a>` : esc(h.entidade)}</td><td>${esc(h.acao)}</td><td>${esc(h.de)}${h.de || h.para ? " → " : ""}${esc(h.para)}</td></tr>`).join("")}
    </tbody></table></div>`);
  $("#reset").onclick = () => { if (confirm("Apagar tudo e restaurar os dados de demonstração?")) { db = seed(); save(); telaAudit(); toast("Dados restaurados."); } };
}

/* ---------- roteador ---------- */
function rota() {
  const h = location.hash || "#/";
  if (h === "#/sair") { localStorage.removeItem(SKEY); filtro = { q: "", cliente: "", sev: "", status: "abertos" }; location.hash = "#/login"; return; }
  if (!sess()) return telaLogin();
  if (h === "#/login") return (location.hash = "#/");
  const base = h.split("?")[0];
  if (base.startsWith("#/achado/")) return telaAchado(base.slice(9));
  ({ "#/": telaPainel, "#/achados": telaAchados, "#/importar": telaImportar, "#/clientes": telaClientes, "#/solicitacoes": telaSolic, "#/relatorio": telaRel, "#/auditoria": telaAudit }[base] || telaPainel)();
  window.scrollTo(0, 0);
}
document.addEventListener("click", e => { const tr = e.target.closest("[data-go]"); if (tr) location.hash = tr.dataset.go; });
addEventListener("hashchange", rota);
save(); rota();
