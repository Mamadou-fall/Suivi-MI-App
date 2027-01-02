/* ============================================================
   Suivi MI — application personnelle (Mamadou Fall / Soned Afrique)
   Vanilla JS, sans backend : tout est stocké dans le navigateur
   (localStorage), comme pointage. Voir README.md pour le détail
   des choix techniques et des limites honnêtes de chaque fonction
   "intelligente".
   ============================================================ */

/* ---------------- Utilitaires génériques ---------------- */
const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const todayISO = () => new Date().toISOString().slice(0, 10);

function parseAnyDate(v) {
  if (!v) return null;
  if (v instanceof Date) return v;
  if (typeof v === "number") { // Excel serial date
    const epoch = new Date(Date.UTC(1899, 11, 30));
    return new Date(epoch.getTime() + v * 86400000);
  }
  const s = String(v).trim();
  // dd/mm/yyyy ou dd-mm-yyyy
  let m = s.match(/^(\d{1,2})[\/\-](\d{1,2})[\/\-](\d{2,4})$/);
  if (m) {
    let [, d, mo, y] = m;
    if (y.length === 2) y = "20" + y;
    return new Date(+y, +mo - 1, +d);
  }
  // yyyy-mm-dd
  m = s.match(/^(\d{4})-(\d{1,2})-(\d{1,2})/);
  if (m) return new Date(+m[1], +m[2] - 1, +m[3]);
  const d2 = new Date(s);
  return isNaN(d2) ? null : d2;
}
function toISO(d) { return d ? d.toISOString().slice(0, 10) : ""; }
function fmtDate(iso) {
  if (!iso) return "—";
  const d = parseAnyDate(iso);
  if (!d) return iso;
  return d.toLocaleDateString("fr-FR", { day: "2-digit", month: "short", year: "numeric" });
}
function daysBetween(fromISO, toDateObj) {
  const d = parseAnyDate(fromISO);
  if (!d) return null;
  const ms = d.setHours(0,0,0,0) - new Date(toDateObj || new Date()).setHours(0,0,0,0);
  return Math.round(ms / 86400000);
}
function escapeHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
}
// Implémentation JS pure de SHA-256 (sans dépendance), utilisée UNIQUEMENT en secours :
// sur un ordinateur où le fichier est ouvert directement (double-clic, pas de serveur),
// le navigateur considère souvent ça comme un contexte "non sécurisé" et bloque l'API
// crypto.subtle — ce qui empêchait le code d'accès de fonctionner sur ordinateur tout
// en marchant sur téléphone (où l'appli est servie normalement). Ce repli garantit que
// ça marche partout, peu importe comment le fichier est ouvert.
function sha256Fallback(ascii) {
  function rightRotate(v, a) { return (v >>> a) | (v << (32 - a)); }
  const maxWord = Math.pow(2, 32);
  let i, j, result = "";
  const words = [];
  const asciiBitLength = ascii.length * 8;
  let hash = sha256Fallback.h, k = sha256Fallback.k;
  if (!k) {
    hash = sha256Fallback.h = [];
    k = sha256Fallback.k = [];
    let primeCounter = 0;
    const isComposite = {};
    for (let candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (Math.pow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
  }
  hash = hash.slice();
  ascii += "\x80";
  while (ascii.length % 64 - 56) ascii += "\x00";
  for (i = 0; i < ascii.length; i++) {
    j = ascii.charCodeAt(i);
    if (j >> 8) return null; // hors ASCII : on laisse l'appelant retenter autrement
    words[i >> 2] |= j << ((3 - i) % 4) * 8;
  }
  words[words.length] = (asciiBitLength / maxWord) | 0;
  words[words.length] = asciiBitLength;
  for (j = 0; j < words.length;) {
    const w = words.slice(j, j += 16);
    const oldHash = hash;
    hash = hash.slice(0, 8);
    for (i = 0; i < 64; i++) {
      const w15 = w[i - 15], w2 = w[i - 2];
      const a = hash[0], e = hash[4];
      const temp1 = hash[7]
        + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
        + ((e & hash[5]) ^ ((~e) & hash[6]))
        + k[i]
        + (w[i] = (i < 16) ? w[i] : (
            w[i - 16]
            + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3))
            + w[i - 7]
            + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))
          ) | 0);
      const temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
        + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
      hash = [(temp1 + temp2) | 0].concat(hash);
      hash[4] = (hash[4] + temp1) | 0;
    }
    for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
  }
  for (i = 0; i < 8; i++) {
    for (j = 3; j + 1; j--) {
      const b = (hash[i] >> (j * 8)) & 255;
      result += (b < 16 ? "0" : "") + b.toString(16);
    }
  }
  return result;
}
async function sha256(text) {
  const norm = text.trim().toLowerCase();
  if (window.crypto && window.crypto.subtle) {
    try {
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(norm));
      return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
    } catch (e) { /* contexte non sécurisé (ex. fichier ouvert en double-clic) : on bascule ci-dessous */ }
  }
  return sha256Fallback(norm) || norm; // norm est du secours ultime, ne devrait jamais servir (code d'accès = texte ASCII simple)
}
function toast(msg) {
  let t = $("#toast");
  if (!t) {
    t = document.createElement("div");
    t.id = "toast";
    t.style.cssText = "position:fixed;left:50%;bottom:92px;transform:translateX(-50%);background:#0B3D1C;color:#fff;padding:10px 18px;border-radius:999px;font-size:13px;z-index:999;box-shadow:0 6px 20px rgba(0,0,0,.3);opacity:0;transition:opacity .25s";
    document.body.appendChild(t);
  }
  t.textContent = msg;
  t.style.opacity = "1";
  clearTimeout(t._h);
  t._h = setTimeout(() => (t.style.opacity = "0"), 2400);
}

/* ---------------- Stockage (localStorage) ---------------- */
const DB = {
  get(key, fallback) {
    try { const v = localStorage.getItem("ami_" + key); return v ? JSON.parse(v) : fallback; }
    catch { return fallback; }
  },
  set(key, value) { localStorage.setItem("ami_" + key, JSON.stringify(value)); },
};

const state = {
  manifs: DB.get("manifs", []),
  reunions: DB.get("reunions", []),
  journal: DB.get("journal", []),
  notes: DB.get("notes", []),
  customLinks: DB.get("customLinks", []),
  settings: DB.get("settings", { theme: "light", alertsOn: false, alertDays: 5, signatureDefault: "", cheffeNom: "", cheffeEmail: "", monEmail: "", lireToutTableau: false }),
  team: DB.get("team", {}),
  reunionCols: DB.get("reunionCols", []),
  tachesManuelles: DB.get("tachesManuelles", []),
  archivesMi: DB.get("archivesMi", []),
};
function saveManifs() { DB.set("manifs", state.manifs); }
function saveReunions() { DB.set("reunions", state.reunions); }
function saveJournal() { DB.set("journal", state.journal); }
function saveSettings() { DB.set("settings", state.settings); }
// Historique des mails envoyés (type + département) — pour suggérer, la fois
// suivante, le type de mail le plus souvent envoyé pour ce département.
state.mailLog = DB.get("mailLog", []);
function saveMailLog() { DB.set("mailLog", state.mailLog); }
function logMailSent(type, departement) {
  state.mailLog.push({ date: todayISO(), type: type || "manuel", departement: departement || "" });
  if (state.mailLog.length > 500) state.mailLog = state.mailLog.slice(-500);
  saveMailLog();
}
function suggestMailTypeFor(departement) {
  if (!departement) return null;
  const counts = {};
  state.mailLog.filter(m => m.departement === departement).forEach(m => { counts[m.type] = (counts[m.type] || 0) + 1; });
  const best = Object.entries(counts).sort((a, b) => b[1] - a[1])[0];
  if (!best) return null;
  return { type: best[0], count: best[1] };
}
function saveNotes() { DB.set("notes", state.notes); }
function saveCustomLinks() { DB.set("customLinks", state.customLinks); }
function saveTeam() { DB.set("team", state.team); }
function saveReunionCols() { DB.set("reunionCols", state.reunionCols); }
function saveTachesManuelles() { DB.set("tachesManuelles", state.tachesManuelles); }
function saveArchivesMi() { DB.set("archivesMi", state.archivesMi); }
function logJournal(action, detail) {
  state.journal.push({ id: uid(), at: Date.now(), action, detail });
  if (state.journal.length > 300) state.journal = state.journal.slice(-300);
  saveJournal();
}

const STATUTS = {
  en_cours:     { label: "En cours",        color: "var(--blue)",  dot: "dot-blue" },
  a_letude:     { label: "À l'étude",       color: "var(--amber)", dot: "dot-amber" },
  deja_envoyee: { label: "Déjà envoyée",    color: "var(--blue)",  dot: "dot-blue" },
  retenue:      { label: "Retenue",         color: "var(--blue)",  dot: "dot-blue" },
  deposee:      { label: "Déposée",         color: "var(--accent)",dot: "dot-green" },
  ecartee:      { label: "Écartée",         color: "var(--mute)",  dot: "dot-amber" },
};

// Les 4 départements de Soned Afrique concernés par le suivi, chacun avec sa couleur.
const DEPARTMENTS = {
  DHA:  { label: "DHA",  color: "#1F7A3D" },
  DGR:  { label: "DGR",  color: "#1C6E9C" },
  DIGC: { label: "DIGC", color: "#B4791A" },
  DIED: { label: "DIED", color: "#7A3DB4" },
};
let reunionDeptFilter = "DHA";

// Règle reprise du vrai tableau Excel de suivi des MI (formule "=Dépôt-5") :
// le dossier doit être remis à la COMM 5 jours avant la date de dépôt réelle.
const COMM_DELAI_JOURS = 5;
function commDepotDate(dateDepotIso) {
  const d = parseAnyDate(dateDepotIso);
  if (!d) return "";
  const c = new Date(d);
  c.setDate(c.getDate() - COMM_DELAI_JOURS);
  return toISO(c);
}

/* AMI = pas encore confirmé — MI = confirmé (dès que retenue ou déposée) */
const CONFIRMED_STATUTS = ["retenue", "deposee"];
function confirmTag(m) {
  return CONFIRMED_STATUTS.includes(m.statut)
    ? { label: "MI", bg: "var(--green-dark)" }
    : { label: "AMI", bg: "var(--amber)" };
}

/* ============================================================
   AUTHENTIFICATION (phrase d'accès + espace développeur)
   ============================================================ */
function ensureDeviceToken() {
  let t = localStorage.getItem("ami_deviceToken");
  if (!t) {
    t = (crypto.randomUUID ? crypto.randomUUID() : uid() + uid()).slice(0, 18);
    localStorage.setItem("ami_deviceToken", t);
  }
  return t;
}
ensureDeviceToken();

// Code d'accès fixe demandé par Mamadou (sécurité des données Soned) : plus de
// choix/réinitialisation personnalisée, juste ce code à entrer à chaque ouverture
// (comparé sans tenir compte des majuscules, pour ne pas bloquer sur "mhd"/"MHD").
const DEFAULT_ACCESS_PHRASE = "MHD";
async function initAuth() {
  let authHash = localStorage.getItem("ami_authHash");
  // Migration : un appareil déjà utilisé avec l'ancien mot de passe par défaut passe
  // automatiquement au nouveau code ("MHD"), sans que Mamadou ait à réinitialiser
  // manuellement — seul un appareil où la phrase a été changée à la main n'est pas touché.
  const oldDefaultHash = await sha256("soned afrique 2026");
  if (authHash === oldDefaultHash) { localStorage.removeItem("ami_authHash"); authHash = null; }
  if (!authHash) {
    authHash = await sha256(DEFAULT_ACCESS_PHRASE.toLowerCase());
    localStorage.setItem("ami_authHash", authHash);
  }
  const lockSub = $("#lockSub"), lockBtn = $("#lockBtn"), lockInput = $("#lockInput"), lockError = $("#lockError");
  lockSub.textContent = "Entrez le code d'accès";

  lockBtn.onclick = async () => {
    const val = lockInput.value.trim();
    if (val.length < 3) { lockError.textContent = "Code trop court."; return; }
    const hash = await sha256(val.toLowerCase());
    if (hash === authHash) {
      lockError.textContent = "";
      enterApp();
    } else {
      lockError.textContent = "Phrase incorrecte. Réessaie.";
    }
  };
  $("#lockForgot").onclick = () => {
    openModal(`
      <h3>Espace développeur</h3>
      <p class="muted">Identifiant de cet appareil :</p>
      <p class="doc-preview">${escapeHtml(localStorage.getItem("ami_deviceToken"))}</p>
      <p class="muted">Si besoin, tu peux réinitialiser l'accès (tes données — manifestations, réunions — resteront intactes) : le code reviendra au code par défaut (« ${DEFAULT_ACCESS_PHRASE} »).</p>
      <button class="btn btn-primary btn-block" id="resetAuthBtn">Réinitialiser le code d'accès</button>
    `);
    $("#resetAuthBtn").onclick = () => {
      localStorage.removeItem("ami_authHash");
      closeModal();
      location.reload();
    };
  };
}
// Insertion unique des vrais dossiers envoyés (TABLEAU_MI_DU_5_JANVIER_2027.xlsx),
// lus et répartis par département — ne s'exécute qu'une fois, jamais en double, et
// n'écrase rien de ce qui a déjà été saisi depuis.
function seedRealDataOnce() {
  if (DB.get("seedRealV1", false)) return;
  if (typeof SEED_REAL_MANIFS === "undefined" || typeof SEED_REAL_REUNIONS === "undefined") return;
  const manifIdMap = {};
  SEED_REAL_MANIFS.forEach(m => {
    const id = uid();
    manifIdMap[m.id] = id;
    state.manifs.push({ id, titre: m.titre, partenaire: m.partenaire, clientBailleur: m.clientBailleur,
      departement: m.departement, statut: m.statut, dateDepot: m.dateDepot || "" });
  });
  SEED_REAL_REUNIONS.forEach(r => {
    state.reunions.push({
      id: uid(), manifId: manifIdMap[r.manifId] || "", titre: r.titre, departement: r.departement,
      numero: r.numero, dateReunion: r.dateReunion || "", dateDepot: r.dateDepot || "", dateReception: r.dateReception || "",
      coordonnateur: r.coordonnateur || "", partenaire: r.partenaire || "", clientBailleur: r.clientBailleur || "",
      pays: r.pays || "", referenceDepot: r.referenceDepot || "", dateRemiseComm: "", dateEvalComm: "",
      confirme: !!r.confirme, boucle: false, lu: true, notes: r.notes || "", resultat: r.resultat || "",
    });
  });
  saveManifs(); saveReunions();
  DB.set("seedRealV1", true);
  logJournal("import_reunions", `Import initial du vrai tableau : ${SEED_REAL_MANIFS.length} dossier(s), ${SEED_REAL_REUNIONS.length} réunion(s), répartis par département.`);
}
function enterApp() {
  $("#lockScreen").classList.add("hidden");
  $("#app").classList.remove("hidden");
  seedRealDataOnce();
  renderAll();
  scheduleAlertChecks();
}

/* ============================================================
   THÈME — un seul thème Soned Afrique (le mode sombre a été retiré)
   ============================================================ */
function applyTheme() {
  document.documentElement.removeAttribute("data-theme");
}

/* ============================================================
   NAVIGATION
   ============================================================ */
function showView(name) {
  $$(".view").forEach(v => v.classList.add("hidden"));
  $("#view-" + name).classList.remove("hidden");
  $$(".nav-btn").forEach(b => b.classList.toggle("active", b.dataset.view === name));
  window.scrollTo({ top: 0 });
}
$$(".nav-btn").forEach(b => b.addEventListener("click", () => showView(b.dataset.view)));

/* ============================================================
   MODALE GÉNÉRIQUE
   ============================================================ */
function openModal(html) {
  $("#modalBox").innerHTML = `<button class="modal-close" onclick="closeModal()">✕</button>${html}`;
  $("#modalBack").classList.remove("hidden");
}
function closeModal() { $("#modalBack").classList.add("hidden"); }
$("#modalBack").addEventListener("click", e => { if (e.target.id === "modalBack") closeModal(); });
window.closeModal = closeModal;

/* ============================================================
   ALERTES (accueil + notifications)
   ============================================================ */
function computeAlerts() {
  const alerts = [];
  const days = state.settings.alertDays || 5;
  state.manifs.forEach(m => {
    // Les manifestations écartées ne sont plus suivies. Une fois confirmée (MI),
    // même après dépôt, on continue de suivre le dossier tant que la date de dépôt
    // approche ou vient de passer — c'est justement ce qu'il faut garder sous les yeux.
    if (!m.dateDepot || m.statut === "ecartee") return;
    const left = daysBetween(m.dateDepot, new Date());
    if (left !== null && left <= days) {
      const confirmed = CONFIRMED_STATUTS.includes(m.statut);
      alerts.push({
        kind: left < 0 ? "red" : left <= 3 ? "red" : "amber",
        title: left < 0 ? `Dépôt dépassé — ${m.titre}` : `Dépôt dans ${left} j — ${m.titre}`,
        sub: `${confirmed ? "MI confirmée" : "AMI"} · ${m.partenaire || "—"} · ${fmtDate(m.dateDepot)}`,
      });
    }
    // Échéance interne : remise du dossier à la COMM, 5 jours avant le dépôt réel.
    const commDate = commDepotDate(m.dateDepot);
    const leftComm = daysBetween(commDate, new Date());
    if (commDate && leftComm !== null && leftComm >= 0 && leftComm <= days && m.statut !== "deposee") {
      alerts.push({
        kind: leftComm === 0 ? "red" : "amber",
        title: leftComm === 0 ? `À remettre à la COMM aujourd'hui — ${m.titre}` : `À remettre à la COMM dans ${leftComm} j — ${m.titre}`,
        sub: `${m.departement || "—"} · ${m.partenaire || "—"} · dépôt réel ${fmtDate(m.dateDepot)}`,
      });
    }
  });
  state.reunions.forEach(r => {
    const left = daysBetween(r.dateReunion, new Date());
    if (left !== null && left >= 0 && left <= 2) {
      alerts.push({
        kind: "blue",
        title: left === 0 ? `Réunion ${r.numero||1} aujourd'hui — ${reunionDossierLabel(r)}` : `Réunion ${r.numero||1} dans ${left} j — ${reunionDossierLabel(r)}`,
        sub: `${r.departement || "—"} · ${fmtDate(r.dateReunion)}`,
      });
    }
  });
  // Rappel des tâches ajoutées manuellement, dès que leur date arrive (ou est dépassée).
  (state.tachesManuelles || []).forEach(t => {
    if (t.done || !t.date) return;
    const left = daysBetween(t.date, new Date());
    if (left !== null && left <= 0) {
      alerts.push({ kind: left < 0 ? "red" : "amber", title: `Tâche — ${t.texte}`, sub: `Prévue le ${fmtDate(t.date)}` });
    }
  });
  return alerts;
}
function scheduleAlertChecks() {
  renderHomeAlerts();
  checkNotifications();
  setInterval(checkNotifications, 60 * 1000);
  setInterval(updateClock, 30 * 1000);
}
function checkNotifications() {
  if (!state.settings.alertsOn) return;
  if (!("Notification" in window) || Notification.permission !== "granted") return;
  const alerts = computeAlerts();
  const sentKey = "ami_notifSentDay";
  const today = todayISO();
  const sentToday = DB.get("notifSentDay", "");
  if (sentToday === today) return; // une notification résumée par jour suffit, pas de spam
  if (alerts.length) {
    new Notification("Suivi MI — alertes", { body: alerts.slice(0, 3).map(a => a.title).join(" · "), icon: "icons/icon-192.png" });
    DB.set("notifSentDay", today);
  }
}

/* ============================================================
   RENDU : ACCUEIL
   ============================================================ */
function renderHomeAlerts() {
  const alerts = computeAlerts();
  $("#alertCount").textContent = alerts.length || "";
  const box = $("#homeAlerts");
  if (!alerts.length) {
    box.innerHTML = `<div class="alert-row alert-green"><span style="font-size:20px">✅</span><div><b>Rien d'urgent</b><span>Aucune alerte pour le moment.</span></div></div>`;
    return;
  }
  box.innerHTML = alerts.map(a => `
    <div class="alert-row alert-${a.kind}">
      <span style="font-size:20px">${a.kind === "red" ? "🔴" : a.kind === "amber" ? "🟠" : "🔵"}</span>
      <div><b>${escapeHtml(a.title)}</b><span>${escapeHtml(a.sub)}</span></div>
    </div>`).join("");
}
function updateClock() {
  const el = $("#clockTime"), ed = $("#clockDate");
  if (!el) return;
  const now = new Date();
  el.textContent = now.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });
  ed.textContent = now.toLocaleDateString("fr-FR", { weekday: "long", day: "2-digit", month: "long", year: "numeric" });
}
function renderHome() {
  updateClock();
  renderHomeAlerts();
  const total = state.manifs.length;
  const retenues = state.manifs.filter(m => m.statut === "retenue" || m.statut === "deposee").length;
  const reunionsAVenir = state.reunions.filter(r => (daysBetween(r.dateReunion, new Date()) ?? -1) >= 0).length;
  $("#kpiRow").innerHTML = kpiHtml(total, retenues, reunionsAVenir);
  const recent = [...state.manifs].sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0)).slice(0, 4);
  $("#homeRecent").innerHTML = recent.length ? recent.map(manifRowHtml).join("") : `<p class="muted">Aucune manifestation enregistrée pour l'instant.</p>`;
  bindManifRowClicks("#homeRecent");
}
function kpiHtml(total, retenues, reunions) {
  return `
    <div class="kpi"><b>${total}</b><span>Manifestations</span></div>
    <div class="kpi"><b>${retenues}</b><span>Retenues/déposées</span></div>
    <div class="kpi"><b>${reunions}</b><span>Réunions à venir</span></div>`;
}

/* ============================================================
   MANIFESTATIONS
   ============================================================ */
function manifRowHtml(m) {
  const st = STATUTS[m.statut] || STATUTS.en_cours;
  const ct = confirmTag(m);
  return `
    <div class="item-row" data-id="${m.id}" data-kind="manif">
      <span class="item-dot ${st.dot}"></span>
      <div class="item-main">
        <b><span class="pill pill-tiny" style="background:${ct.bg}">${ct.label}</span> ${escapeHtml(m.titre || "(sans titre)")}</b>
        <span>${escapeHtml(m.partenaire || "—")} · ${escapeHtml(m.departement || "—")} · dépôt ${fmtDate(m.dateDepot)}</span>
      </div>
      <span class="pill" style="background:${st.color}">${st.label}</span>
      <span class="chev">›</span>
    </div>`;
}
function bindManifRowClicks(scope) {
  $$(`${scope} .item-row[data-kind="manif"]`).forEach(row => {
    row.addEventListener("click", () => openManifDetail(row.dataset.id));
  });
}
function renderManifList() {
  const q = $("#manifSearch").value.trim().toLowerCase();
  const f = $("#manifFilter").value;
  let list = state.manifs.filter(m =>
    (!f || m.statut === f) &&
    (!q || [m.titre, m.partenaire, m.departement].some(v => (v || "").toLowerCase().includes(q)))
  );
  list.sort((a, b) => (parseAnyDate(a.dateDepot) || 0) - (parseAnyDate(b.dateDepot) || 0));
  $("#manifList").innerHTML = list.length ? list.map(manifRowHtml).join("") : `<p class="muted">Aucun résultat.</p>`;
  bindManifRowClicks("#manifList");
  const nbMI = list.filter(m => confirmTag(m).label === "MI").length;
  $("#manifStats").textContent = list.length ? `${list.length} dossier${list.length>1?"s":""} · ${nbMI} MI confirmée${nbMI>1?"s":""}` : "";
}
$("#manifSearch").addEventListener("input", renderManifList);
$("#manifFilter").addEventListener("change", renderManifList);

function manifFormHtml(m = {}) {
  return `
    <h3>${m.id ? "Modifier" : "Nouvelle"} manifestation</h3>
    <div class="form-row"><label>Titre</label><input id="f_titre" value="${escapeHtml(m.titre || "")}"></div>
    <div class="form-row"><label>Partenaire</label><input id="f_partenaire" value="${escapeHtml(m.partenaire || "")}"></div>
    <div class="form-row"><label>Département</label>
      <select id="f_departement">
        ${["DHA","DGR","DIGC","DIED","Autre"].map(d => `<option ${m.departement===d?"selected":""}>${d}</option>`).join("")}
      </select>
    </div>
    <div class="form-row"><label>Date de réunion</label><input type="date" id="f_dateReunion" value="${m.dateReunion || ""}"></div>
    <div class="form-row"><label>Date de dépôt</label><input type="date" id="f_dateDepot" value="${m.dateDepot || ""}"></div>
    <div class="form-row"><label>Date de dépôt à la COMM</label><input type="date" id="f_dateDepotComm" value="${commDepotDate(m.dateDepot)}" readonly style="opacity:.75"></div>
    <div class="form-row"><label>Statut</label>
      <select id="f_statut">${Object.entries(STATUTS).map(([k,v]) => `<option value="${k}" ${m.statut===k?"selected":""}>${v.label}</option>`).join("")}</select>
    </div>
    <div class="form-row"><label>Notes</label><textarea id="f_notes" rows="3">${escapeHtml(m.notes || "")}</textarea></div>
    <div class="form-row">
      <label>Capture de l'offre (image)</label>
      <p class="muted" style="margin:0 0 6px">Importe une capture d'écran, ou colle-la directement (Ctrl+V) juste après avoir fait la capture.</p>
      <div class="sig-import-box" id="f_offreImgBox">
        <div class="sig-import-placeholder" id="f_offreImgPlaceholder">📎 Cliquer pour importer, ou coller (Ctrl+V)</div>
        <img id="f_offreImgPreview" class="sig-import-preview ${m.offreImage ? "" : "hidden"}" src="${m.offreImage || ""}">
      </div>
      <input type="file" id="f_offreImgFile" accept="image/*" class="hidden">
      ${m.offreImage ? `<button type="button" class="btn btn-outline btn-sm" id="f_offreImgClear" style="margin-top:6px">Retirer l'image</button>` : ""}
    </div>
    <div class="modal-actions">
      <button class="btn btn-primary btn-block" id="manifSaveBtn">Enregistrer</button>
      ${m.id ? `<button class="btn btn-outline" id="manifDelBtn">Supprimer</button>` : ""}
    </div>`;
}
function openManifForm(id) {
  const m = id ? state.manifs.find(x => x.id === id) : {};
  openModal(manifFormHtml(m || {}));
  // Lit la date à voix haute quand on la fixe, surtout utile pour les MI
  // confirmées qu'on doit "exposer" — ça évite de la relire des yeux en pressé.
  $("#f_dateDepot").addEventListener("input", e => {
    $("#f_dateDepotComm").value = commDepotDate(e.target.value);
  });
  $("#f_dateDepot").addEventListener("change", e => {
    if (!e.target.value) return;
    const confirmed = CONFIRMED_STATUTS.includes($("#f_statut").value);
    speak(`Date de dépôt ${confirmed ? "pour cette MI" : ""} : ${fmtDate(e.target.value)}. Remise à la COMM le ${fmtDate(commDepotDate(e.target.value))}.`);
  });
  // Capture de l'offre : import classique (clic) ou collage direct (Ctrl+V) après
  // une capture d'écran — pratique quand on est sur un site de marchés.
  let offreImage = m.offreImage || "";
  function setOffreImage(dataUrl) {
    offreImage = dataUrl;
    $("#f_offreImgPreview").src = dataUrl;
    $("#f_offreImgPreview").classList.remove("hidden");
    toast("Capture ajoutée.");
  }
  $("#f_offreImgBox").addEventListener("click", () => $("#f_offreImgFile").click());
  $("#f_offreImgFile").addEventListener("change", e => {
    const file = e.target.files[0]; if (!file) return;
    const reader = new FileReader();
    reader.onload = ev => setOffreImage(ev.target.result);
    reader.readAsDataURL(file);
  });
  const pasteHandler = e => {
    const items = (e.clipboardData || {}).items || [];
    for (const item of items) {
      if (item.type.startsWith("image/")) {
        const file = item.getAsFile();
        const reader = new FileReader();
        reader.onload = ev => setOffreImage(ev.target.result);
        reader.readAsDataURL(file);
        e.preventDefault();
        break;
      }
    }
  };
  document.addEventListener("paste", pasteHandler);
  const cleanupPaste = () => document.removeEventListener("paste", pasteHandler);
  $(".modal-close")?.addEventListener("click", cleanupPaste, { once: true });
  $("#modalBack").addEventListener("click", e => { if (e.target.id === "modalBack") cleanupPaste(); }, { once: true });
  if (m.id) $("#f_offreImgClear")?.addEventListener("click", () => {
    offreImage = ""; $("#f_offreImgPreview").classList.add("hidden"); $("#f_offreImgPreview").src = "";
  });
  $("#manifSaveBtn").onclick = () => {
    cleanupPaste();
    const data = {
      id: m.id || uid(),
      titre: $("#f_titre").value.trim(),
      partenaire: $("#f_partenaire").value.trim(),
      departement: $("#f_departement").value,
      dateReunion: $("#f_dateReunion").value,
      dateDepot: $("#f_dateDepot").value,
      statut: $("#f_statut").value,
      notes: $("#f_notes").value.trim(),
      offreImage,
      updatedAt: Date.now(),
    };
    const idx = state.manifs.findIndex(x => x.id === data.id);
    const prevStatut = idx >= 0 ? state.manifs[idx].statut : null;
    if (idx >= 0) state.manifs[idx] = { ...state.manifs[idx], ...data };
    else state.manifs.push(data);
    if (idx < 0) logJournal("dossier_cree", `Dossier créé : ${data.titre || "(sans titre)"}`);
    else if (prevStatut !== data.statut) logJournal("statut_change", `${data.titre || "(sans titre)"} — statut : ${(STATUTS[prevStatut]||{}).label || prevStatut} → ${(STATUTS[data.statut]||{}).label || data.statut}`);
    else logJournal("dossier_modifie", `Dossier modifié : ${data.titre || "(sans titre)"}`);
    saveManifs(); closeModal(); renderAll();
    toast("Manifestation enregistrée.");
  };
  if (m && m.id) $("#manifDelBtn").onclick = () => {
    state.manifs = state.manifs.filter(x => x.id !== m.id);
    logJournal("dossier_supprime", `Dossier supprimé : ${m.titre || "(sans titre)"}`);
    saveManifs(); closeModal(); renderAll();
    toast("Manifestation supprimée.");
  };
}
function openManifDetail(id) {
  const m = state.manifs.find(x => x.id === id);
  if (!m) return;
  const st = STATUTS[m.statut] || STATUTS.en_cours;
  const ct = confirmTag(m);
  const dept = DEPARTMENTS[m.departement];
  openModal(`
    <h3>${escapeHtml(m.titre || "(sans titre)")}</h3>
    <span class="pill" style="background:${ct.bg}">${ct.label}</span>
    <span class="pill" style="background:${st.color}">${st.label}</span>
    ${dept ? `<span class="pill" style="background:${dept.color}">${dept.label}</span>` : ""}
    <div class="doc-preview" style="margin-top:12px">
Partenaire : ${escapeHtml(m.partenaire || "—")}
Département : ${escapeHtml(m.departement || "—")}
Date de réunion : ${fmtDate(m.dateReunion)}
Date de dépôt : ${fmtDate(m.dateDepot)}
Date de dépôt à la COMM : ${fmtDate(commDepotDate(m.dateDepot))}

Notes :
${escapeHtml(m.notes || "—")}
    </div>
    ${m.offreImage ? `<div style="margin-top:12px"><b>Capture de l'offre :</b>
      <img src="${m.offreImage}" style="width:100%; border-radius:10px; margin-top:6px; border:1px solid var(--line)">
      <a class="btn btn-outline btn-sm btn-block" style="margin-top:6px" href="${m.offreImage}" download="offre-${(m.titre||"dossier").replace(/[^a-z0-9]+/gi,"-")}.png">Télécharger l'image</a>
    </div>` : ""}
    <div class="modal-actions">
      <button class="btn btn-primary btn-block" id="manifEditBtn">Modifier</button>
      <button class="btn btn-outline btn-block" id="manifDownloadBtn">⬇️ Télécharger ce dossier</button>
      ${m.statut !== "deposee" ? `<button class="btn btn-outline btn-block" id="manifFinalizeBtn">✅ Finaliser et marquer déposé</button>` : ""}
      <button class="btn btn-outline btn-block" id="manifTranslateBtn">🌐 Traduire (EN / ES)</button>
    </div>`);
  $("#manifEditBtn").onclick = () => openManifForm(id);
  $("#manifDownloadBtn").onclick = () => downloadManifDossier(m);
  $("#manifFinalizeBtn")?.addEventListener("click", () => { finalizeManifDepot(m); closeModal(); renderAll(); });
  $("#manifTranslateBtn").addEventListener("click", () => openManifTranslate(m));
}
// Télécharge la fiche d'un dossier en PDF, nommé directement avec sa date — pratique
// pour classer les MI en dossiers sur l'ordinateur.
function downloadManifDossier(m) {
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF();
  const ML = 16, PW = 210;
  try { doc.addImage(SONED_LOGO, "PNG", ML, 12, 18, 18); } catch {}
  doc.setFontSize(15); doc.setFont(undefined, "bold"); doc.text("SONED-Afrique — Suivi MI", ML + 22, 20);
  doc.setFont(undefined, "normal"); doc.setFontSize(9); doc.text("Fiche de dossier — générée le " + todayFr(), ML + 22, 26);
  doc.setDrawColor(11,61,28); doc.line(ML, 34, PW - ML, 34);
  let y = 46;
  doc.setFontSize(14); doc.setFont(undefined, "bold");
  const titreLines = doc.splitTextToSize(m.titre || "(sans titre)", PW - 2*ML);
  doc.text(titreLines, ML, y); y += titreLines.length * 7 + 6;
  doc.setFont(undefined, "normal"); doc.setFontSize(11);
  const info = [
    ["Statut", (STATUTS[m.statut] || STATUTS.en_cours).label],
    ["Département", m.departement || "—"],
    ["Partenaire", m.partenaire || "—"],
    ["Date de réunion", fmtDate(m.dateReunion)],
    ["Date de dépôt", fmtDate(m.dateDepot)],
    ["Date de dépôt à la COMM", fmtDate(commDepotDate(m.dateDepot))],
  ];
  info.forEach(([k, v]) => { doc.setFont(undefined, "bold"); doc.text(`${k} :`, ML, y); doc.setFont(undefined, "normal"); doc.text(String(v), ML + 60, y); y += 7; });
  y += 4;
  doc.setFont(undefined, "bold"); doc.text("Notes / historique :", ML, y); y += 7;
  doc.setFont(undefined, "normal");
  const notesLines = doc.splitTextToSize(m.notes || "—", PW - 2*ML);
  doc.text(notesLines, ML, y);
  const dateTag = (m.dateDepot || m.dateReunion || todayISO());
  const slug = (m.titre || "dossier").toLowerCase().replace(/[^a-z0-9]+/gi, "-").slice(0, 40);
  doc.save(`MI-${dateTag}-${slug}.pdf`);
  logJournal("dossier_telecharge", `Dossier téléchargé : ${m.titre || "(sans titre)"}`);
}
$("#manifAddBtn").addEventListener("click", () => openManifForm());

/* -------- Import / export Excel (reconnaissance des colonnes) -------- */
// Reprend la structure du vrai tableau Excel de suivi des MI de Soned Afrique :
// une feuille par département (DHA, DGR, DIGC, DIED), avec des lignes de titre
// au-dessus des en-têtes, et des colonnes "... à la COMM" qui sont l'échéance
// interne déjà calculée automatiquement par l'application (voir commDepotDate) —
// on ne les importe donc jamais comme "date de dépôt".
const MANIF_ALIASES = {
  titre: ["titre", "objet", "intitule", "manifestation", "offre", "sujet"],
  partenaire: ["partenaire"],
  clientBailleur: ["bailleur", "client"],
  coordonnateur: ["coordonnateur"],
  departement: ["departement", "service", "direction"],
  pays: ["pays"],
  reference: ["reference"],
  dateReunion: ["date de reunion", "date reunion", "reunion"],
  dateDepot: ["date de depot", "date limite de depot", "date limite", "deadline", "depot"],
  statut: ["statut", "etat", "status"],
  abandonnee: ["abandonnee"],
  shortlistee: ["short listee", "shortlistee"],
  perdue: ["perdue"],
  observations: ["observations", "observation"],
};
const REUNION_ALIASES = {
  dateReception: ["date reception", "dates reception"],
  dateReunion: ["date de reunion", "date reunion", "date"],
  dateDepot: ["date de depot", "date limite", "date limite de depot", "date limite depot", "deadline", "echeance", "depot"],
  departement: ["departement", "service", "direction"],
  coordonnateur: ["coordonnateur"],
  partenaire: ["partenaire"],
  clientBailleur: ["bailleur", "client"],
  pays: ["pays"],
  referenceDepot: ["reference"],
  responsables: ["responsables", "responsable", "charge de", "pilote", "employe"],
  titre: ["titre", "objet", "sujet", "manifestation", "dossier"],
  notes: ["notes", "remarques", "observation"],
  decision: ["decision", "conclusion", "suite a donner"],
  confirme: ["confirme", "depose", "statut"],
  abandonnee: ["abandonnee"],
  shortlistee: ["short listee", "shortlistee"],
  perdue: ["perdue"],
};
// Le vrai journal du tableau Soned accumule une entrée datée par réunion dans UNE
// seule cellule "Observations" : "(18/12/2026)R1:texte\n(22/12/2026) R2:texte...".
// On éclate ça en une ligne de réunion par entrée (numéro et date pris dans le
// texte), comme dans l'application (une ligne = une réunion), au lieu de tout
// mettre dans une seule case qui mélangerait tout.
const OBS_ENTRY_RE = /\(\s*(\d{1,2}\/\d{1,2}\/\d{2,4})\s*\)\s*R\s*(\d+)\s*:?/gi;
function cleanImportedText(s) {
  if (!s) return "";
  return String(s).replace(/\u00a0/g, " ").replace(/\s*\n\s*/g, " ").replace(/\t+/g, " ").replace(/ {2,}/g, " ").trim();
}
function parseObservationEntries(raw) {
  const text = String(raw || "");
  const matches = [...text.matchAll(OBS_ENTRY_RE)];
  if (!matches.length) return [];
  return matches.map((m, i) => {
    const start = m.index + m[0].length;
    const end = i + 1 < matches.length ? matches[i + 1].index : text.length;
    return { dateTxt: m[1], body: cleanImportedText(text.slice(start, end)) };
  });
}
// Détection de statut par mots-clés dans le texte d'une observation — reconnaît
// ce qui est écrit "à la main" dans le vrai tableau (décliné, désistement,
// abandon, dépôt confirmé...) pour proposer un statut, modifiable ensuite.
function detectResultatFromText(text) {
  const n = String(text || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
  const out = { resultat: "", confirme: false };
  if (/\b(decline|a decline|desistement|se desiste|abandon)/.test(n)) out.resultat = "perdue";
  else if (/short\s*list/.test(n)) out.resultat = "shortlistee";
  if (/depose|depot confirme/.test(n) && !/en attente de la confirmation/.test(n)) out.confirme = true;
  return out;
}
function normalizeHeader(h) {
  return String(h || "").toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "").trim();
}
function mapRowToFields(headers, row, aliases) {
  const obj = {};
  headers.forEach((h, i) => {
    const nh = normalizeHeader(h);
    // Colonnes "... à la COMM" (échéance interne) : déjà recalculées automatiquement
    // par l'application, on ne les importe jamais comme si c'était un autre champ.
    if (!nh || /(^|[^a-z])comm([^a-z]|$)/.test(nh)) return;
    for (const [field, alist] of Object.entries(aliases)) {
      if (obj[field] !== undefined) continue; // une colonne déjà remplie par une colonne précédente plus pertinente
      if (alist.some(a => nh.includes(a))) { obj[field] = row[i]; break; }
    }
  });
  return obj;
}
// Les vrais fichiers Soned (ex. le tableau de suivi des MI) ont des lignes de titre/logo
// au-dessus des en-têtes de colonnes — on cherche donc la ligne qui ressemble le plus
// à une ligne d'en-têtes plutôt que de supposer que c'est toujours la première.
function detectHeaderRow(rows, aliasPool) {
  let bestIdx = 0, bestScore = 0;
  for (let i = 0; i < Math.min(rows.length, 20); i++) {
    let score = 0;
    rows[i].forEach(cell => {
      const nh = normalizeHeader(cell);
      if (nh && aliasPool.some(a => nh.includes(a))) score++;
    });
    if (score > bestScore) { bestScore = score; bestIdx = i; }
  }
  return bestIdx;
}
function sheetToHeaderedRows(ws, aliasPool) {
  const allRows = XLSX.utils.sheet_to_json(ws, { header: 1, raw: true, defval: "" });
  if (!allRows.length) return { headers: [], rows: [] };
  const hIdx = detectHeaderRow(allRows, aliasPool);
  const headers = allRows[hIdx];
  const rows = allRows.slice(hIdx + 1).filter(r => r.some(c => c !== ""));
  return { headers, rows };
}
function readWorkbookFile(file, aliases, cb) {
  const reader = new FileReader();
  reader.onload = e => {
    const wb = XLSX.read(e.target.result, { type: "array" });
    const aliasPool = Object.values(aliases).flat();
    const ws = wb.Sheets[wb.SheetNames[0]];
    const { headers, rows } = sheetToHeaderedRows(ws, aliasPool);
    if (!headers.length) { toast("Fichier vide ou colonnes non reconnues."); return; }
    cb(headers, rows);
  };
  reader.readAsArrayBuffer(file);
}
// Variante multi-feuilles : le vrai tableau Soned a une feuille par département
// (DHA, DGR, DIGC, DIED) — on les lit toutes, pas seulement la première.
function readWorkbookAllSheets(file, aliases, cb) {
  const reader = new FileReader();
  reader.onload = e => {
    const wb = XLSX.read(e.target.result, { type: "array" });
    const aliasPool = Object.values(aliases).flat();
    const sheets = wb.SheetNames.map(name => {
      const { headers, rows } = sheetToHeaderedRows(wb.Sheets[name], aliasPool);
      return { name, headers, rows };
    }).filter(s => s.headers.length && s.rows.length);
    if (!sheets.length) { toast("Fichier vide ou colonnes non reconnues."); return; }
    cb(sheets);
  };
  reader.readAsArrayBuffer(file);
}
$("#manifImportBtn").addEventListener("click", () => $("#manifImportFile").click());
$("#manifImportFile").addEventListener("change", e => {
  const file = e.target.files[0]; if (!file) return;
  readWorkbookAllSheets(file, MANIF_ALIASES, sheets => {
    let n = 0;
    sheets.forEach(({ name, headers, rows }) => {
      // Si la feuille ne contient pas de colonne Département, son nom l'indique
      // (ex. "DIGC 2025") — c'est le cas du vrai tableau Soned, une feuille par département.
      const sheetDept = Object.keys(DEPARTMENTS).find(k => name.toUpperCase().includes(k));
      rows.forEach(r => {
        const f = mapRowToFields(headers, r, MANIF_ALIASES);
        if (!f.titre && !f.partenaire) return;
        const dR = parseAnyDate(f.dateReunion), dD = parseAnyDate(f.dateDepot);
        // Les colonnes Abandonnée/Short listée/Perdue sont presque toujours vides dans
        // le vrai fichier : à défaut, on déduit "Déposée" d'une date de dépôt renseignée.
        let statut = "en_cours";
        if (String(f.perdue || f.abandonnee || "").trim()) statut = "ecartee";
        else if (String(f.shortlistee || "").trim()) statut = "retenue";
        else if (dD) statut = "deposee";
        const noteBits = [];
        if (f.coordonnateur) noteBits.push(`Coordonnateur : ${f.coordonnateur}`);
        if (f.clientBailleur) noteBits.push(`Client/Bailleur : ${f.clientBailleur}`);
        if (f.pays) noteBits.push(`Pays : ${f.pays}`);
        if (f.reference) noteBits.push(`Référence dépôt : ${f.reference}`);
        if (f.observations) noteBits.push(`Historique :\n${f.observations}`);
        state.manifs.push({
          id: uid(), titre: f.titre || "", partenaire: f.partenaire || "",
          departement: (f.departement && DEPARTMENTS[String(f.departement).toUpperCase()]) ? String(f.departement).toUpperCase() : (sheetDept || ""),
          dateReunion: dR ? toISO(dR) : "", dateDepot: dD ? toISO(dD) : "",
          statut, notes: noteBits.join("\n\n"), updatedAt: Date.now(),
        });
        n++;
      });
    });
    saveManifs(); renderAll();
    logJournal("import_manifs", `${n} manifestation(s) importée(s) depuis ${sheets.length} feuille(s) (${sheets.map(s => s.name).join(", ")})`);
    toast(`${n} manifestation(s) importée(s) depuis ${sheets.length} feuille(s).`);
  });
  e.target.value = "";
});
$("#manifExportBtn").addEventListener("click", async () => {
  // Export "intelligent" avec vraies couleurs de cellule (comme une mise en forme
  // conditionnelle Excel) : vert pour les MI confirmées, orange pour les AMI à l'étude,
  // gris pour les écartées. Utilise ExcelJS (la version gratuite de SheetJS ne peut pas
  // écrire de couleurs de cellule).
  const wb = new ExcelJS.Workbook();
  const ws = wb.addWorksheet("Manifestations");
  const cols = ["Badge", "Titre", "Partenaire", "Département", "Date de réunion", "Date de dépôt", "Statut", "Notes"];
  ws.addRow(cols);
  ws.getRow(1).font = { bold: true };
  ws.getRow(1).fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FF0B3D1C" } };
  ws.getRow(1).font = { bold: true, color: { argb: "FFFFFFFF" } };
  ws.columns = cols.map(() => ({ width: 20 }));
  state.manifs.forEach(m => {
    const ct = confirmTag(m);
    const confirmed = ct.label === "MI";
    const row = ws.addRow([
      ct.label, m.titre, m.partenaire, m.departement,
      fmtDate(m.dateReunion), fmtDate(m.dateDepot),
      (STATUTS[m.statut] || {}).label || m.statut, m.notes,
    ]);
    const argb = m.statut === "ecartee" ? "FFE1E1E1" : confirmed ? "FFD9F2E0" : "FFFBE9CC";
    row.eachCell(cell => { cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb } }; });
  });
  ws.addRow([]);
  const nbMI = state.manifs.filter(m => confirmTag(m).label === "MI").length;
  ws.addRow(["Total", state.manifs.length, "", "", "", "", `${nbMI} MI confirmée(s)`]);
  const buf = await wb.xlsx.writeBuffer();
  const blob = new Blob([buf], { type: "application/octet-stream" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = `Suivi-MI-Manifestations-${todayISO()}.xlsx`; a.click();
});

/* ============================================================
   RÉUNIONS
   ============================================================ */
function reunionDossierLabel(r) {
  if (r.manifId) {
    const m = state.manifs.find(x => x.id === r.manifId);
    if (m) return m.titre || "(sans titre)";
  }
  return r.titre || "(dossier libre)";
}
function suggestNextReunionName(manifId, departement) {
  // Numérotation "Réunion 1, 2, 3..." PAR DOSSIER : si une manifestation est liée,
  // on compte seulement les réunions déjà faites sur ce même dossier. Sinon on
  // retombe sur une numérotation par département.
  let max = 0;
  state.reunions.forEach(r => {
    const sameDossier = manifId ? r.manifId === manifId : (!r.manifId && r.departement === departement);
    if (!sameDossier) return;
    const n = +(r.numero || 0);
    if (n) max = Math.max(max, n);
  });
  return max + 1;
}
// Les exposés de MI ont lieu le mardi et le vendredi : une nouvelle réunion propose
// automatiquement la prochaine de ces deux dates (aujourd'hui compris si c'est déjà l'un des deux jours).
function nextMeetingDate(fromDate) {
  const d = new Date(fromDate || new Date());
  d.setHours(0, 0, 0, 0);
  for (let i = 0; i < 8; i++) {
    const day = d.getDay(); // 2 = mardi, 5 = vendredi
    if (day === 2 || day === 5) return toISO(d);
    d.setDate(d.getDate() + 1);
  }
  return toISO(d);
}
const RESULTAT_LABELS = { abandonnee: "Abandonnée", shortlistee: "Short listée", perdue: "Perdue", en_attente: "En attente" };
// Champs communs à TOUT le dossier (partagés par toutes les réunions d'un même
// manifId) : les modifier sur une réunion les applique aussitôt à toutes les
// réunions du même dossier — un seul endroit à remplir, comme demandé.
const DOSSIER_LEVEL_FIELDS = ["partenaire", "coordonnateur", "clientBailleur", "pays",
  "referenceDepot", "dateReception", "dateDepot", "dateRemiseComm", "dateEvalComm",
  "resultat", "confirme", "boucle"];
function dossierGroupKey(r) {
  return r.manifId || ("__sans_dossier__" + (r.titre || "").trim().toLowerCase());
}
function applyDossierFieldChange(r, field, value) {
  if (!DOSSIER_LEVEL_FIELDS.includes(field)) return;
  const key = dossierGroupKey(r);
  state.reunions.forEach(o => {
    if (o.id !== r.id && dossierGroupKey(o) === key) o[field] = value;
  });
  if (r.manifId && ["partenaire", "clientBailleur", "dateDepot"].includes(field)) {
    const m = state.manifs.find(x => x.id === r.manifId);
    if (m) { m[field] = value; saveManifs(); }
  }
}
// Responsable par département (plus par dossier) : le taper une fois pour un
// département l'applique automatiquement à tous les dossiers actuels ET futurs
// de ce département.
state.deptResponsables = DB.get("deptResponsables", {});
function saveDeptResponsables() { DB.set("deptResponsables", state.deptResponsables); }
// Une teinte différente par dossier (pas par réunion), pour repérer d'un coup d'œil
// où commence et où s'arrête chaque dossier dans le tableau groupé.
const DOSSIER_COLORS = [
  { bg: "rgba(31,122,61,.07)", border: "#1F7A3D" },
  { bg: "rgba(28,110,156,.07)", border: "#1C6E9C" },
  { bg: "rgba(180,121,26,.07)", border: "#B4791A" },
  { bg: "rgba(122,61,180,.07)", border: "#7A3DB4" },
  { bg: "rgba(180,57,26,.07)", border: "#B4391A" },
  { bg: "rgba(47,143,143,.07)", border: "#2F8F8F" },
  { bg: "rgba(160,32,96,.07)", border: "#A02060" },
  { bg: "rgba(90,110,40,.07)", border: "#5A6E28" },
];
function reunionRowColor(num) {
  // Une couleur différente par numéro de réunion sur un même dossier, pour ne pas
  // mélanger visuellement "Réunion 1" et "Réunion 2" d'un même suivi.
  const palette = ["#1F7A3D", "#1C6E9C", "#B4791A", "#7A3DB4", "#B4391A", "#2F8F8F"];
  return palette[(num - 1) % palette.length];
}
function renderDeptTabs() {
  $("#deptTabs").innerHTML = Object.entries(DEPARTMENTS).map(([key, d]) => `
    <button class="dept-tab${key === reunionDeptFilter ? " active" : ""}" data-dept="${key}"
      style="background:${d.color}">${d.label}</button>`).join("");
  $$(".dept-tab").forEach(btn => btn.addEventListener("click", () => {
    reunionDeptFilter = btn.dataset.dept; renderReunionList();
  }));
}
function manifOptionsHtml(selectedId) {
  const opts = ['<option value="">— dossier libre —</option>'].concat(
    state.manifs.map(m => `<option value="${m.id}" ${m.id === selectedId ? "selected" : ""}>${escapeHtml(m.titre || "(sans titre)")}</option>`),
    ['<option value="__new__">+ Créer un nouveau dossier…</option>']
  );
  return opts.join("");
}
// Crée automatiquement une manifestation à partir des infos d'une réunion
// (titre, partenaire, département) quand aucun dossier existant ne correspond déjà —
// pour ne pas avoir à remplir Manifestations et Réunions séparément.
function findOrCreateManifFor({ titre, partenaire, departement, dateDepot }) {
  const t = (titre || "").trim().toLowerCase();
  if (t) {
    const existing = state.manifs.find(m => (m.titre || "").trim().toLowerCase() === t);
    if (existing) return existing.id;
  }
  if (!t && !(partenaire || "").trim()) return "";
  const m = {
    id: uid(), titre: titre || "(sans titre)", partenaire: partenaire || "",
    departement: DEPARTMENTS[departement] ? departement : "DHA",
    statut: "a_letude", dateDepot: dateDepot || "",
  };
  state.manifs.push(m); saveManifs();
  logJournal("dossier_cree", `Dossier créé automatiquement depuis une réunion : ${m.titre}`);
  return m.id;
}
const REUNION_COL_LABELS = { dateReunion: "Date réunion", notes: "Observation", lu: "Lu",
  // Champs du dossier (affichés dans l'en-tête de groupe, gardés ici pour la lecture
  // à voix haute colonne par colonne si jamais ils sont encore demandés ailleurs).
  partenaire: "Partenaire", coordonnateur: "Coordonnateur", clientBailleur: "Client/Bailleur",
  pays: "Pays", dateReception: "Date réception", dateDepot: "Date dépôt", dateRemiseComm: "Date remise COM",
  dateEvalComm: "Date éval. COM", referenceDepot: "Référence dépôt", resultat: "Résultat",
  confirme: "Confirmé / déposé", boucle: "Bouclé" };
function renderReunionHead() {
  const base = ["Réunion", "Date réunion", "Observation", "Lu"];
  const baseFields = ["", "dateReunion", "notes", "lu"];
  $("#reunionTableHead").innerHTML = `<tr>` + base.map((label, i) => {
    const f = baseFields[i];
    return `<th>${f ? `<button class="th-voice" data-col="${f}" title="Lire cette colonne à voix haute">🔊</button> ` : ""}${label}<span class="th-resizer"></span></th>`;
  }).join("") + state.reunionCols.map(c =>
    `<th><button class="th-voice" data-col="custom:${c.id}" title="Lire cette colonne à voix haute">🔊</button> ${escapeHtml(c.label)}
      <button class="th-del" data-delcol="${c.id}" title="Supprimer la colonne">✕</button><span class="th-resizer"></span></th>`
  ).join("") + `<th></th></tr>`;
  $$(".th-voice", $("#reunionTableHead")).forEach(btn => btn.addEventListener("click", () => readReunionColumn(btn.dataset.col)));
  $$(".th-del", $("#reunionTableHead")).forEach(btn => btn.addEventListener("click", () => {
    if (!confirm("Supprimer cette colonne (et son contenu) pour toutes les réunions ?")) return;
    state.reunionCols = state.reunionCols.filter(c => c.id !== btn.dataset.delcol);
    saveReunionCols(); renderReunionList();
  }));
  makeColumnsResizable($("#reunionTable"));
}
// Redimensionnement des colonnes façon tableur : on fait glisser la poignée à
// droite d'un en-tête pour élargir/réduire cette colonne (et sa largeur reste
// tant qu'on ne quitte pas la page — comme ajuster une colonne Excel).
function makeColumnsResizable(table) {
  if (!table) return;
  table.querySelectorAll("th").forEach(th => {
    const handle = th.querySelector(".th-resizer");
    if (!handle) return;
    handle.addEventListener("mousedown", e => {
      e.preventDefault();
      const startX = e.pageX, startWidth = th.offsetWidth;
      handle.classList.add("resizing");
      function onMove(ev) {
        th.style.width = Math.max(50, startWidth + (ev.pageX - startX)) + "px";
      }
      function onUp() {
        handle.classList.remove("resizing");
        document.removeEventListener("mousemove", onMove);
        document.removeEventListener("mouseup", onUp);
      }
      document.addEventListener("mousemove", onMove);
      document.addEventListener("mouseup", onUp);
    });
  });
}
function currentReunionList() {
  // Groupées par dossier (pas mélangées entre elles comme avant), pour qu'on voie
  // d'un coup d'œil toutes les réunions d'un même dossier à la suite, dans l'ordre
  // (Réunion 1, 2, 3...). Les dossiers eux-mêmes sont classés par date de réception
  // (le plus ancien reçu en premier), comme demandé.
  const rows = state.reunions.filter(r => (r.departement || "DHA") === reunionDeptFilter);
  const groups = new Map();
  rows.forEach(r => {
    const key = r.manifId || ("__sans_dossier__" + (r.titre || "").trim().toLowerCase());
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  });
  const groupList = [...groups.values()].map(groupRows => {
    groupRows.sort((a, b) => (+a.numero || 0) - (+b.numero || 0));
    const recDates = groupRows.map(r => parseAnyDate(r.dateReception)).filter(Boolean);
    const minReception = recDates.length ? Math.min(...recDates) : Infinity;
    return { rows: groupRows, minReception };
  });
  groupList.sort((a, b) => a.minReception - b.minReception);
  return groupList.flatMap(g => g.rows);
}
function readReunionColumn(col) {
  const list = currentReunionList();
  if (!list.length) { toast("Aucune ligne à lire pour ce département."); return; }
  let label, values;
  if (col.startsWith("custom:")) {
    const colId = col.slice(7);
    const def = state.reunionCols.find(c => c.id === colId);
    label = def ? def.label : "colonne";
    values = list.map(r => (r.custom && r.custom[colId]) || "vide");
  } else {
    label = REUNION_COL_LABELS[col] || col;
    values = list.map(r => {
      if (col === "manifId") return reunionDossierLabel(r);
      if (col === "confirme") return r.confirme ? "confirmé" : "non confirmé";
      if (col === "boucle") return r.boucle ? "bouclé" : "non bouclé";
      if (col === "lu") return r.lu ? "lu" : "non lu";
      if (["dateReunion", "dateDepot", "dateReception", "dateRemiseComm", "dateEvalComm"].includes(col)) return fmtDate(r[col]);
      if (col === "resultat") return RESULTAT_LABELS[r.resultat] || "en cours";
      return r[col] || "vide";
    });
  }
  const full = `Colonne ${label}. ` + values.map((v, i) => `Réunion ${list[i].numero || i+1} : ${v}.`).join(" ");
  speak(full);
}
// En-tête de groupe : toutes les infos communes au DOSSIER (une seule fois, pas
// répétées à chaque réunion) — modifiables ici, et propagées à toutes les réunions
// du dossier dès qu'on change un champ (voir applyDossierFieldChange / bindReunionTableEvents).
function dossierHeaderHtml(r, tint) {
  const dept = r.departement || reunionDeptFilter;
  const responsable = state.deptResponsables[dept] || "";
  const df = (key, label, value, type) => `<div class="df"><label>${label}</label><input type="${type || "text"}" data-dossier-field="${key}" value="${escapeHtml(value || "")}"></div>`;
  return `<tr class="dossier-sep" data-group-key="${escapeHtml(dossierGroupKey(r))}" data-dept="${dept}" style="background:${tint.bg};border-left:6px solid ${tint.border}">
    <td colspan="100"><div class="dossier-sep-inner">
      <div class="dossier-title-row">
        <span class="dossier-title">📁 ${escapeHtml(reunionDossierLabel(r))}</span>
        <button type="button" class="dossier-rename-btn" title="Renommer ce dossier">✏️</button>
        <button type="button" class="dossier-play-btn" title="Lire ce dossier à voix haute (saute ce qui est déjà lu)">🔊 Lire</button>
        <button type="button" class="dossier-add-reunion-btn" data-manif-id="${r.manifId || ""}" data-titre="${escapeHtml(r.titre || "")}" data-partenaire="${escapeHtml(r.partenaire || "")}" title="Ajouter une réunion à ce dossier">+ Réunion</button>
      </div>
      <div class="dossier-fields">
        ${df("partenaire", "Partenaire", r.partenaire)}
        ${df("coordonnateur", "Coordonnateur", r.coordonnateur)}
        ${df("clientBailleur", "Client/Bailleur", r.clientBailleur)}
        ${df("pays", "Pays", r.pays)}
        ${df("dateReception", "Date réception", r.dateReception, "date")}
        <div class="df"><label>Dépôt à la COMM (-5j)</label><input type="date" value="${commDepotDate(r.dateDepot)}" readonly style="opacity:.7" title="Calculée automatiquement"></div>
        ${df("dateDepot", "Date de dépôt", r.dateDepot, "date")}
        ${df("dateRemiseComm", "Date remise COM", r.dateRemiseComm, "date")}
        ${df("dateEvalComm", "Date éval. COM", r.dateEvalComm, "date")}
        ${df("referenceDepot", "Référence dépôt", r.referenceDepot)}
        <div class="df"><label>Résultat</label><select data-dossier-field="resultat">
          <option value="" ${!r.resultat ? "selected" : ""}>En cours</option>
          ${Object.entries(RESULTAT_LABELS).map(([k,l]) => `<option value="${k}" ${r.resultat===k?"selected":""}>${l}</option>`).join("")}
        </select></div>
        <div class="df-break"></div>
        <div class="df df-check"><label><input type="checkbox" data-dossier-field="confirme" ${r.confirme ? "checked" : ""}> Confirmé / déposé</label></div>
        <div class="df df-check"><label><input type="checkbox" data-dossier-field="boucle" ${r.boucle ? "checked" : ""}> Bouclé</label></div>
        <div class="df-break"></div>
        <div class="df"><label>Responsable (${DEPARTMENTS[dept]?.label || dept})</label><input data-dept-field="responsable" value="${escapeHtml(responsable)}" placeholder="Chef de département"></div>
      </div>
    </div></td>
  </tr>`;
}
function renderReunionList() {
  renderDeptTabs();
  renderReunionHead();
  const list = currentReunionList();
  $("#reunionEmptyMsg").style.display = list.length ? "none" : "block";
  const nbConfirmees = list.filter(r => r.confirme).length;
  $("#reunionStats").textContent = list.length
    ? `${list.length} réunion${list.length>1?"s":""} · ${nbConfirmees} confirmée${nbConfirmees>1?"s":""}/déposée${nbConfirmees>1?"s":""}`
    : "";
  let lastGroupKey = null;
  let groupIdx = -1;
  $("#reunionTableBody").innerHTML = list.map(r => {
    const num = r.numero || 1;
    const groupKey = dossierGroupKey(r);
    let sepRow = "";
    if (groupKey !== lastGroupKey) {
      lastGroupKey = groupKey;
      groupIdx++;
      sepRow = dossierHeaderHtml(r, DOSSIER_COLORS[groupIdx % DOSSIER_COLORS.length]);
    }
    const tint = DOSSIER_COLORS[groupIdx % DOSSIER_COLORS.length];
    const rowClass = [
      r.confirme ? "row-confirmed" : "",
      r.resultat ? "row-resultat" : "",
      r.boucle ? "row-boucle" : "",
      r.lu ? "row-lu" : "",
    ].filter(Boolean).join(" ");
    return `${sepRow}
    <tr data-id="${r.id}" class="${rowClass}" style="background:${tint.bg}">
      <td><span class="reunion-badge" style="background:${reunionRowColor(num)}">Réunion ${num}</span></td>
      <td><input type="date" data-field="dateReunion" value="${r.dateReunion || ""}"></td>
      <td class="cell-wrap"><textarea data-field="notes" placeholder="Observation" class="cell-decision">${escapeHtml(r.notes || "")}</textarea><button type="button" class="dictee-btn" title="Dictée vocale">🎙️</button><button type="button" class="resume-btn" title="Résumer avec Claude">✨</button></td>
      <td style="text-align:center"><input type="checkbox" data-field="lu" ${r.lu ? "checked" : ""} title="Déjà lue / traitée — sert à ce que la lecture audio ne la relise plus et enchaîne automatiquement sur la suite"></td>
      ${state.reunionCols.map(c => `<td><input data-customcol="${c.id}" value="${escapeHtml((r.custom && r.custom[c.id]) || "")}"></td>`).join("")}
      <td><button class="row-del" data-del="${r.id}" title="Supprimer">🗑️</button></td>
    </tr>`;
  }).join("");
  bindReunionTableEvents();
}
function bindReunionTableEvents() {
  const body = $("#reunionTableBody");
  body.querySelectorAll(".dossier-add-reunion-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const manifId = btn.dataset.manifId || "";
      const titre = btn.dataset.titre || "";
      const partenaire = btn.dataset.partenaire || "";
      const departement = reunionDeptFilter;
      const numero = suggestNextReunionName(manifId, departement);
      // On récupère les champs communs déjà saisis sur ce dossier (coordonnateur, pays,
      // résultat...) pour que la nouvelle réunion les ait déjà, au lieu de repartir à vide.
      const sibling = state.reunions.find(o => dossierGroupKey(o) === (manifId || ("__sans_dossier__" + titre.trim().toLowerCase())));
      const shared = {};
      DOSSIER_LEVEL_FIELDS.forEach(f => { shared[f] = sibling ? sibling[f] : (f === "confirme" || f === "boucle" ? false : ""); });
      state.reunions.push({
        id: uid(), manifId, titre, departement, numero,
        dateReunion: nextMeetingDate(), notes: "", lu: false, ...shared,
      });
      saveReunions(); renderReunionList();
      logJournal("reunion_ajoutee", `Réunion ${numero} ajoutée directement au dossier ${titre || reunionDossierLabel({manifId})}`);
      toast(`Réunion ${numero} ajoutée à ce dossier pour le ${fmtDate(nextMeetingDate())} — remplis la date et l'observation.`);
    });
  });
  body.querySelectorAll(".dossier-rename-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const tr = btn.closest("tr");
      const groupKey = tr.dataset.groupKey;
      const r = state.reunions.find(o => dossierGroupKey(o) === groupKey); if (!r) return;
      const current = reunionDossierLabel(r);
      const titre = prompt("Renommer ce dossier :", current);
      if (!titre || !titre.trim() || titre.trim() === current) return;
      if (r.manifId) {
        const m = state.manifs.find(x => x.id === r.manifId);
        if (m) { m.titre = titre.trim(); saveManifs(); }
      } else {
        state.reunions.forEach(o => { if (dossierGroupKey(o) === groupKey) o.titre = titre.trim(); });
        saveReunions();
      }
      renderAll();
      toast("Dossier renommé.");
    });
  });
  body.querySelectorAll(".dossier-play-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const groupKey = btn.closest("tr").dataset.groupKey;
      speakDossier(groupKey);
    });
  });
  body.querySelectorAll("[data-dossier-field]").forEach(el => {
    const evt = (el.tagName === "SELECT" || el.type === "checkbox" || el.type === "date") ? "change" : "blur";
    el.addEventListener(evt, () => {
      const tr = el.closest("tr");
      const groupKey = tr.dataset.groupKey;
      const r = state.reunions.find(o => dossierGroupKey(o) === groupKey); if (!r) return;
      const field = el.dataset.dossierField;
      const value = el.type === "checkbox" ? el.checked : el.value.trim();
      r[field] = value;
      applyDossierFieldChange(r, field, value);
      if (field === "resultat" && value) {
        const already = state.reunions.filter(o => dossierGroupKey(o) === groupKey);
        logJournal("decision", `Dossier ${reunionDossierLabel(r)} — résultat : ${RESULTAT_LABELS[value] || value}`);
      }
      if (field === "confirme" && value) logJournal("reunion_confirmee", `Dossier ${reunionDossierLabel(r)} marqué confirmé/déposé`);
      saveReunions();
      renderReunionList();
      toast("Enregistré pour tout le dossier.");
    });
  });
  body.querySelectorAll("[data-dept-field='responsable']").forEach(el => {
    el.addEventListener("blur", () => {
      const dept = el.closest("tr").dataset.dept;
      state.deptResponsables[dept] = el.value.trim();
      saveDeptResponsables();
      renderReunionList();
      toast(`Responsable enregistré pour tout le département ${DEPARTMENTS[dept]?.label || dept}.`);
    });
  });
  body.querySelectorAll(".dictee-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const textarea = btn.previousElementSibling;
      toggleDictation(btn, textarea);
    });
  });
  // Résumer avec Claude : les observations dictées sont souvent longues (les employés
  // parlent beaucoup) — on prépare un texte à résumer et on ouvre Claude, comme pour
  // le mail imprévu (l'application ne peut pas appeler une IA toute seule, hors ligne).
  body.querySelectorAll(".resume-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      const textarea = btn.parentElement.querySelector("textarea");
      if (!textarea || !textarea.value.trim()) { toast("Rien à résumer pour l'instant."); return; }
      const prompt = `Résume ce compte-rendu d'observation en une seule phrase claire, en français, sans rien inventer :\n\n${textarea.value.trim()}`;
      navigator.clipboard.writeText(prompt).catch(()=>{});
      window.open("https://claude.ai/new", "_blank");
      toast("Texte copié — colle-le dans Claude, puis reviens coller le résumé ici.");
    });
  });
  // Ici, [data-field] ne concerne plus que les 3 colonnes propres à CHAQUE réunion :
  // date de réunion, observation, lu (tout le reste — coordonnateur, pays, résultat...
  // — est désormais dans l'en-tête du dossier, géré par [data-dossier-field] ci-dessus).
  body.querySelectorAll("[data-field]").forEach(el => {
    const evt = (el.tagName === "SELECT" || el.type === "checkbox" || el.type === "date") ? "change" : "blur";
    el.addEventListener(evt, () => {
      const id = el.closest("tr").dataset.id;
      const r = state.reunions.find(x => x.id === id); if (!r) return;
      const field = el.dataset.field;
      const value = el.type === "checkbox" ? el.checked : el.value.trim();
      // Statut détecté dans le texte (décliné, désistement, dépôt confirmé...) : on ne
      // l'applique que si rien n'a encore été choisi à la main, et ça concerne tout le
      // dossier (propagation), pas que cette réunion.
      let statutAuto = "";
      if (field === "notes" && value) {
        const det = detectResultatFromText(value);
        if (det.resultat && !r.resultat) { r.resultat = det.resultat; statutAuto = RESULTAT_LABELS[det.resultat]; applyDossierFieldChange(r, "resultat", det.resultat); }
        if (det.confirme && !r.confirme) { r.confirme = true; statutAuto = statutAuto || "Confirmé/déposé"; applyDossierFieldChange(r, "confirme", true); }
      }
      r[field] = value;
      // Réunion marquée "lue" (déjà traitée), dossier toujours en cours (pas de résultat
      // final) : on ouvre tout de suite la réunion suivante, pour ne pas y repenser.
      if ((field === "lu" || field === "resultat") && r.lu && !r.resultat) {
        const key = dossierGroupKey(r);
        const hasNext = state.reunions.some(o => dossierGroupKey(o) === key && +(o.numero||0) > +(r.numero||0));
        if (!hasNext) {
          const nextNum = suggestNextReunionName(r.manifId, r.departement);
          const shared = {}; DOSSIER_LEVEL_FIELDS.forEach(f => shared[f] = r[f]);
          state.reunions.push({
            id: uid(), manifId: r.manifId, titre: r.titre, departement: r.departement,
            numero: nextNum, dateReunion: nextMeetingDate(new Date(Date.now()+86400000)),
            notes: "", lu: false, ...shared,
          });
          logJournal("reunion_ajoutee", `Réunion ${nextNum} créée automatiquement (${reunionDossierLabel(r)}) — dossier toujours en cours`);
          toast(`Réunion ${nextNum} créée automatiquement pour la suite.`);
        }
      }
      saveReunions();
      if (field === "lu" || field === "resultat" || statutAuto) renderAll();
      else toast("Enregistré.");
      if (statutAuto) toast(`Statut détecté automatiquement : ${statutAuto} (modifiable à la main).`);
    });
  });
  body.querySelectorAll("[data-customcol]").forEach(el => {
    el.addEventListener("blur", () => {
      const id = el.closest("tr").dataset.id;
      const r = state.reunions.find(x => x.id === id); if (!r) return;
      r.custom = r.custom || {};
      r.custom[el.dataset.customcol] = el.value.trim();
      saveReunions(); toast("Enregistré.");
    });
  });
  body.querySelectorAll("[data-del]").forEach(btn => btn.addEventListener("click", () => {
    if (!confirm("Supprimer cette ligne de réunion ?")) return;
    state.reunions = state.reunions.filter(x => x.id !== btn.dataset.del);
    saveReunions(); renderReunionList();
  }));
}
function suggestNextReunionNameForExisting(r) {
  // Recalcule le numéro d'une ligne existante après qu'on ait changé son dossier lié,
  // en excluant la ligne elle-même du comptage.
  let max = 0;
  state.reunions.forEach(other => {
    if (other.id === r.id) return;
    const sameDossier = r.manifId ? other.manifId === r.manifId : (!other.manifId && other.departement === r.departement);
    if (!sameDossier) return;
    max = Math.max(max, +(other.numero || 0));
  });
  return max + 1;
}
$("#reunionAddBtn").addEventListener("click", () => {
  const departement = reunionDeptFilter;
  const numero = suggestNextReunionName(null, departement);
  state.reunions.push({
    id: uid(), manifId: "", titre: "", partenaire: "", departement, numero,
    dateReception: "", dateReunion: nextMeetingDate(), dateDepot: "", dateRemiseComm: "", dateEvalComm: "",
    coordonnateur: "", clientBailleur: "", pays: "", referenceDepot: "", resultat: "",
    confirme: false, boucle: false, lu: false, notes: "",
  });
  saveReunions(); renderReunionList();
  logJournal("reunion_ajoutee", `Réunion ${numero} ajoutée (${DEPARTMENTS[departement].label})`);
  toast(`Réunion ${numero} ajoutée pour le ${fmtDate(nextMeetingDate())} (prochain mardi/vendredi) — remplis directement les cases du tableau.`);
});
$("#reunionAddDossierBtn")?.addEventListener("click", () => {
  const titre = prompt("Titre du nouveau dossier :");
  if (!titre || !titre.trim()) return;
  const partenaire = prompt("Partenaire :", "") || "";
  const departement = reunionDeptFilter;
  const manifId = findOrCreateManifFor({ titre: titre.trim(), partenaire, departement, dateDepot: "" });
  const numero = suggestNextReunionName(manifId, departement);
  state.reunions.push({
    id: uid(), manifId, titre: titre.trim(), partenaire, departement, numero,
    dateReception: todayISO(), dateReunion: nextMeetingDate(), dateDepot: "", dateRemiseComm: "", dateEvalComm: "",
    coordonnateur: "", clientBailleur: "", pays: "", referenceDepot: "", resultat: "",
    confirme: false, boucle: false, lu: false, notes: "",
  });
  saveManifs(); saveReunions(); renderAll();
  logJournal("dossier_cree", `Nouveau dossier ajouté depuis le tableau des réunions : ${titre.trim()}`);
  toast(`Dossier « ${titre.trim()} » ajouté avec sa Réunion ${numero}.`);
});
$("#reunionAddColBtn").addEventListener("click", () => {
  const label = prompt("Nom de la nouvelle colonne (ex. Budget, Priorité...) :");
  if (!label || !label.trim()) return;
  state.reunionCols.push({ id: uid(), label: label.trim() });
  saveReunionCols(); renderReunionList();
  toast(`Colonne « ${label.trim()} » ajoutée — comme dans un tableur, remplis-la ligne par ligne.`);
});
$("#reunionImportBtn").addEventListener("click", () => $("#reunionImportFile").click());
// Variante multi-feuilles (comme l'import Manifestations) : le vrai tableau Soned
// a une feuille par département (DHA, DGR, DIGC, DIED) — chaque ligne va désormais
// dans SON département, repéré sur le nom de la feuille, au lieu de tout mélanger
// dans un seul département à l'import comme avant.
$("#reunionImportFile").addEventListener("change", e => {
  const file = e.target.files[0]; if (!file) return;
  readWorkbookAllSheets(file, REUNION_ALIASES, sheets => {
    let n = 0, nManifs = 0;
    sheets.forEach(({ name, headers, rows }) => {
      const sheetDept = Object.keys(DEPARTMENTS).find(k => name.toUpperCase().includes(k));
      rows.forEach(r => {
        const f = mapRowToFields(headers, r, REUNION_ALIASES);
        if (!f.titre && !f.partenaire && !f.coordonnateur) return;
        const dD = parseAnyDate(f.dateDepot), dRecep = parseAnyDate(f.dateReception);
        const departement = (f.departement && DEPARTMENTS[String(f.departement).toUpperCase()])
          ? String(f.departement).toUpperCase() : (sheetDept || reunionDeptFilter);
        const titre = cleanImportedText(f.titre);
        const coordonnateur = cleanImportedText(f.coordonnateur);
        const partenaire = cleanImportedText(f.partenaire);
        const clientBailleur = cleanImportedText(f.clientBailleur);
        const pays = cleanImportedText(f.pays);
        const referenceDepot = cleanImportedText(f.referenceDepot);
        const beforeCount = state.manifs.length;
        const manifId = findOrCreateManifFor({
          titre, partenaire, departement, dateDepot: dD ? toISO(dD) : "",
        });
        if (state.manifs.length > beforeCount) nManifs++;
        // Le journal "Observations" (une cellule, plusieurs réunions datées) devient
        // une ligne de réunion par entrée R1/R2/R3... — sinon tout resterait collé
        // dans une seule case comme avant.
        const entries = parseObservationEntries(f.notes);
        const baseRow = { manifId, titre, departement, coordonnateur, partenaire, clientBailleur,
          pays, referenceDepot, dateRemiseComm: "", dateEvalComm: "",
          dateDepot: dD ? toISO(dD) : "", dateReception: dRecep ? toISO(dRecep) : "" };
        // Résultat/confirmé sont des champs de DOSSIER (pas de réunion) : on prend le
        // dernier détecté dans le journal importé, puis on l'applique à toutes les
        // réunions du dossier créées ci-dessous, pour ne pas en avoir une par réunion.
        let groupResultat = "", groupConfirme = false;
        if (entries.length) {
          entries.forEach((entry, i) => {
            const num = i + 1;
            const m = entry.dateTxt.match(/^(\d{1,2})\/(\d{1,2})\/(\d{2,4})/);
            let iso = "";
            if (m) { let [, dd, mo, yy] = m; if (yy.length === 2) yy = "20" + yy; iso = `${yy}-${mo.padStart(2,"0")}-${dd.padStart(2,"0")}`; }
            const det = detectResultatFromText(entry.body);
            if (det.resultat) groupResultat = det.resultat;
            if (det.confirme) groupConfirme = true;
            state.reunions.push({
              id: uid(), ...baseRow, numero: num, dateReunion: iso,
              notes: entry.body, resultat: "", confirme: false, boucle: false, lu: true,
            });
            n++;
          });
        } else {
          const det = detectResultatFromText(f.notes);
          groupResultat = det.resultat; groupConfirme = det.confirme;
          state.reunions.push({
            id: uid(), ...baseRow, numero: suggestNextReunionName(manifId, departement),
            dateReunion: dRecep ? toISO(dRecep) : (dD ? toISO(dD) : ""),
            notes: cleanImportedText(f.notes), resultat: "", confirme: false, boucle: false, lu: true,
          });
          n++;
        }
        if (groupResultat || groupConfirme) {
          state.reunions.forEach(o => {
            if (o.manifId === manifId) { if (groupResultat) o.resultat = groupResultat; if (groupConfirme) o.confirme = true; }
          });
        }
      });
    });
    saveReunions(); renderAll();
    logJournal("import_reunions", `${n} réunion(s) insérée(s) depuis ${sheets.length} feuille(s) (${sheets.map(s=>s.name).join(", ")})${nManifs ? `, dont ${nManifs} nouveau(x) dossier(s) créé(s)` : ""}`);
    toast(`${n} réunion(s) insérée(s) depuis ${sheets.length} feuille(s), chacune dans son département${nManifs ? ` · ${nManifs} dossier(s) créé(s)` : ""}.`);
  });
  e.target.value = "";
});
// Regroupe les lignes de réunion par dossier (comme le vrai tableau, où toutes les
// réunions d'un même dossier s'accumulent dans UNE seule case Observations), triées
// par numéro — pour reconstituer le journal "(date) Rn : texte" complet d'un dossier.
function reunionGroupsByDossier(list) {
  const groups = new Map();
  list.forEach(r => {
    const key = r.manifId || `__libre__${r.id}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  });
  return [...groups.values()].map(rows => rows.sort((a, b) => (+a.numero || 0) - (+b.numero || 0)));
}
function lastNonEmpty(rows, field) {
  for (let i = rows.length - 1; i >= 0; i--) if (rows[i][field]) return rows[i][field];
  return "";
}
$("#reunionExportBtn").addEventListener("click", async () => {
  // Un seul fichier, un onglet par département — exactement comme le vrai tableau
  // Soned (DHA/DGR/DIGC/DIED) : chaque dossier va dans l'onglet de SON département,
  // plus aucun mélange de tout le monde dans une seule feuille.
  const wb = new ExcelJS.Workbook();
  const year = new Date().getFullYear();
  const logoId = wb.addImage({ base64: SONED_LOGO, extension: "png" });
  Object.entries(DEPARTMENTS).forEach(([key, dept]) => {
    const ws = wb.addWorksheet(`${key} ${year}`);
    ws.addImage(logoId, { tl: { col: 0, row: 0 }, ext: { width: 90, height: 90 } });
    ws.mergeCells("E2:N2");
    ws.getCell("E2").value = `TABLEAU DE SUVI DES MI DE ${year} (${dept.label})`;
    ws.getCell("E2").font = { bold: true, size: 14, color: { argb: "FF0B3D1C" } };
    ws.getCell("E2").alignment = { horizontal: "center" };
    ws.mergeCells("B3:G3");
    ws.getCell("B3").value = "SONED-Afrique — Certifiée ISO 9001-2015 — Un Travail de Qualité dans les Délais";
    ws.getCell("B3").font = { italic: true, size: 10, color: { argb: "FF555555" } };
    const headerRow = ws.getRow(5);
    headerRow.values = TABLEAU_VIERGE_COLS;
    headerRow.font = { bold: true, color: { argb: "FFFFFFFF" } };
    headerRow.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FF0B3D1C" } };
    ws.columns = TABLEAU_VIERGE_COLS.map(() => ({ width: 20 }));
    ws.getRow(1).height = 60;
    const deptRows = state.reunions.filter(r => (r.departement || "DHA") === key);
    const groups = reunionGroupsByDossier(deptRows);
    groups.forEach(rows => {
      const journal = rows.map(r => r.notes).filter(Boolean).join("\n");
      const resultat = rows.find(r => r.resultat)?.resultat || "";
      const row = ws.addRow([
        fmtDate(lastNonEmpty(rows, "dateReception")), fmtDate(commDepotDate(lastNonEmpty(rows, "dateDepot"))),
        fmtDate(lastNonEmpty(rows, "dateDepot")), reunionDossierLabel(rows[rows.length - 1]),
        lastNonEmpty(rows, "coordonnateur"), lastNonEmpty(rows, "partenaire"), lastNonEmpty(rows, "clientBailleur"),
        journal, lastNonEmpty(rows, "pays"), fmtDate(lastNonEmpty(rows, "dateRemiseComm")), fmtDate(lastNonEmpty(rows, "dateEvalComm")),
        lastNonEmpty(rows, "referenceDepot"),
        resultat === "abandonnee" ? "X" : "", resultat === "shortlistee" ? "X" : "", resultat === "perdue" ? "X" : "",
        resultat === "en_attente" ? "X" : "", journal,
      ]);
      if (rows.some(r => r.confirme)) row.eachCell(cell => { cell.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FFD9F2E0" } }; });
    });
  });
  const buf = await wb.xlsx.writeBuffer();
  const blob = new Blob([buf], { type: "application/octet-stream" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = `Suivi-MI-Reunions-${todayISO()}.xlsx`; a.click();
  logJournal("export_reunions", `Export Excel du tableau réunions (4 onglets par département)`);
});
// Génère un tableau Excel vierge, dans le même format que le vrai tableau Soned :
// une feuille par département, avec le logo, le titre et toutes les colonnes —
// mais sans aucune donnée, prêt à être rempli.
const TABLEAU_VIERGE_COLS = ["Date de réception", "Date de dépôt à la COMM= - 05 jours", "Date de Dépôt",
  "Titre MI", "Coordonnateur", "Partenaire", "Client/Bailleur", "Observations", "PAYS",
  "Date de remise à la COMM", "Date d'évaluation/COMM", "Référence de dépôt", "Abandonnée", "Short listée", "Perdue", "En attente", "Observations"];
$("#reunionNewTableBtn").addEventListener("click", async () => {
  const wb = new ExcelJS.Workbook();
  const year = new Date().getFullYear();
  const logoId = wb.addImage({ base64: SONED_LOGO, extension: "png" });
  for (const [key, dept] of Object.entries(DEPARTMENTS)) {
    const ws = wb.addWorksheet(`${key} ${year}`);
    ws.addImage(logoId, { tl: { col: 0, row: 0 }, ext: { width: 90, height: 90 } });
    ws.mergeCells("E2:N2");
    ws.getCell("E2").value = `TABLEAU DE SUVI DES MI DE ${year} (${dept.label})`;
    ws.getCell("E2").font = { bold: true, size: 14, color: { argb: "FF0B3D1C" } };
    ws.getCell("E2").alignment = { horizontal: "center" };
    ws.mergeCells("B3:G3");
    ws.getCell("B3").value = "SONED-Afrique — Certifiée ISO 9001-2015 — Un Travail de Qualité dans les Délais";
    ws.getCell("B3").font = { italic: true, size: 10, color: { argb: "FF555555" } };
    const headerRow = ws.getRow(5);
    headerRow.values = TABLEAU_VIERGE_COLS;
    headerRow.font = { bold: true, color: { argb: "FFFFFFFF" } };
    headerRow.fill = { type: "pattern", pattern: "solid", fgColor: { argb: "FF0B3D1C" } };
    ws.columns = TABLEAU_VIERGE_COLS.map(() => ({ width: 20 }));
    ws.getRow(1).height = 60;
  }
  const buf = await wb.xlsx.writeBuffer();
  const blob = new Blob([buf], { type: "application/octet-stream" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = `Tableau-Suivi-MI-${year}-vierge.xlsx`; a.click();
  logJournal("nouveau_tableau", `Nouveau tableau vierge ${year} téléchargé (4 départements)`);
  toast("Tableau vierge téléchargé — prêt à remplir.");
});
function teamFor(dept) {
  return state.team[dept] || { chef: { nom: "", email: "" }, employes: [] };
}
$("#reunionMailBtn").addEventListener("click", () => {
  openModal(`
    <h3>Envoyer le tableau du jour</h3>
    <p class="muted">À quel moment envoies-tu ce tableau ?</p>
    <div class="stack">
      <button class="btn btn-outline btn-block moment-opt" data-m="Avant la réunion">Avant la réunion</button>
      <button class="btn btn-outline btn-block moment-opt" data-m="Pendant la réunion">Pendant la réunion</button>
      <button class="btn btn-outline btn-block moment-opt" data-m="Après la réunion">Après la réunion (compte rendu)</button>
    </div>`);
  $$(".moment-opt").forEach(btn => btn.addEventListener("click", () => {
    closeModal();
    sendReunionTableMail(btn.dataset.m);
  }));
});
function sendReunionTableMail(moment) {
  const todayIso = toISO(new Date());
  let todays = state.reunions.filter(r => r.dateReunion === todayIso);
  const usedToday = todays.length > 0;
  if (!usedToday) todays = state.reunions.filter(r => r.departement === reunionDeptFilter);
  const body = todays.map(r => {
    const resp = state.deptResponsables[r.departement] || "—";
    return `• Réunion ${r.numero || 1} (${r.departement}) — ${reunionDossierLabel(r)} — partenaire ${r.partenaire || "—"} — resp. ${resp}${r.notes ? " — observation : " + r.notes : ""}`;
  }).join("\n");
  const subject = `${moment} — Tableau des réunions${usedToday ? " du jour" : ""} (${DEPARTMENTS[reunionDeptFilter].label}) — ${fmtDate(todayIso)}`;
  const team = teamFor(reunionDeptFilter);
  const to = team.chef && team.chef.email ? team.chef.email : "";
  const cc = (team.employes || []).map(e => e.email).filter(Boolean).join(",");
  const url = `mailto:${encodeURIComponent(to)}?cc=${encodeURIComponent(cc)}&subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(
    `Bonjour${team.chef && team.chef.nom ? " " + team.chef.nom : ""},\n\nVoici le tableau de suivi à jour (${moment.toLowerCase()}), pour que la prise de relais se fasse directement à partir d'ici :\n\n` +
    (body || "(aucune réunion à ce jour)") + `\n\n(Le fichier Excel exporté Suivi-MI-Reunions-${todayIso}.xlsx peut être joint séparément.)\n\nCordialement,\nMamadou Fall`
  )}`;
  window.location.href = url;
  logJournal("envoi_tableau", `Tableau des réunions envoyé (${moment}, ${DEPARTMENTS[reunionDeptFilter].label})`);
  toast("Ta messagerie va s'ouvrir — pense à joindre le fichier exporté si besoin.");
}

/* -------- Lecture à voix haute (réunions) -------- */
let FR_VOICE = null;
// Indices de prénoms de voix féminines/masculines tels que les nomment Android/Chrome/iOS
// (ex. "Google français", "Microsoft Audrey", "Amelie") — pour choisir une voix féminine
// claire par défaut quand l'appareil en propose plusieurs. Honnêteté : ça reste un choix
// du meilleur candidat disponible, pas une garantie — les voix installées dépendent de
// l'appareil, donc si le résultat ne convient pas, une autre voix pourra être essayée.
const FEMALE_VOICE_HINTS = ["amelie","amélie","audrey","julie","celine","céline","marie","virginie",
  "hortense","lea","léa","chloe","chloé","charlotte","elise","élise","sandra","perrine","siwis","female","femme"];
const MALE_VOICE_HINTS = ["thomas","nicolas","paul","daniel","guillaume","antoine","male","homme"];
function pickFrenchVoice() {
  if (!("speechSynthesis" in window)) return;
  const load = () => {
    const voices = speechSynthesis.getVoices();
    const fr = voices.filter(v => v.lang?.toLowerCase().startsWith("fr"));
    const norm = s => stripAccentsLower(s || "");
    const isFemale = v => FEMALE_VOICE_HINTS.some(h => norm(v.name).includes(stripAccentsLower(h)));
    const isMale = v => MALE_VOICE_HINTS.some(h => norm(v.name).includes(stripAccentsLower(h)));
    FR_VOICE = fr.find(v => isFemale(v) && !isMale(v)) ||
               fr.find(v => v.lang === "fr-FR" && v.localService && !isMale(v)) ||
               fr.find(v => !isMale(v)) ||
               fr[0] || null;
  };
  load();
  speechSynthesis.onvoiceschanged = load;
}
pickFrenchVoice();
// Corrige les cas où la synthèse vocale "coupe" un nom propre sénégalais en
// morceaux à cause d'une apostrophe (ex. "N'Diaye" lu comme "n apostrophe diaye").
// On ne peut pas changer la voix elle-même (dépend de l'appareil), mais on peut
// lui donner un texte qui ne la piège pas.
function fixSenegaleseNames(text) {
  if (!text) return text;
  return text
    // Un nom venu d'Excel garde parfois un retour à la ligne au milieu ("Mama\nDIALLO") —
    // c'est très probablement ce qui "coupe" les noms à la lecture : on aplatit tout.
    .replace(/\s*\n\s*/g, " ")
    .replace(/\bN['’]\s*([A-ZÉÈÀÂÎÔÛ])/g, "Nd$1")   // N'Diaye, N'Dour -> Ndiaye, Ndour
    .replace(/\bM['’]\s*([A-ZÉÈÀÂÎÔÛ])/g, "M$1")     // M'Baye -> Mbaye
    .replace(/\bA['’]\s*([A-ZÉÈÀÂÎÔÛ])/g, "A$1")
    // Un nom de famille tout en MAJUSCULES (courant sur les fiches : "Mama DIALLO",
    // "Abou NDIR") est souvent lu lettre par lettre par la synthèse vocale, comme un
    // sigle ("D-I-A-L-L-O") au lieu du nom complet. On repasse ces mots en
    // Majuscule-minuscule juste pour la lecture, sans toucher à l'affichage.
    .replace(/\b([A-ZÉÈÀÂÎÔÛÇ])([A-ZÉÈÀÂÎÔÛÇ]{2,})\b/g, (m, first, rest) => first + rest.toLowerCase())
    .replace(/\s{2,}/g, " ");
}
function speak(text) {
  if (!("speechSynthesis" in window)) { toast("Lecture vocale non supportée sur cet appareil."); return; }
  speechSynthesis.cancel();
  // Important honnêteté : la prononciation réelle des noms (ex. noms et prénoms
  // sénégalais) dépend de la voix fournie par l'appareil/le navigateur — on ne peut
  // pas la forcer depuis l'application. On évite au moins de couper les noms en
  // petits morceaux (pas de virgules au milieu d'un nom propre) et on met le volume au maximum.
  // Débit ralenti pour que ce soit plus clair/articulé (pas juste plus fort).
  const u = new SpeechSynthesisUtterance(fixSenegaleseNames(text));
  u.lang = "fr-FR"; u.rate = 0.85; u.pitch = 1; u.volume = 1;
  if (FR_VOICE) u.voice = FR_VOICE;
  speechSynthesis.speak(u);
}

/* -------- Dictée automatique (parler au lieu d'écrire) -------- */
// Reconnaissance vocale native du navigateur (pas besoin de serveur) : disponible sur
// Chrome/Edge desktop et Android. Honnêteté : pas supporté sur Safari iPhone/iPad —
// on le signale simplement plutôt que de prétendre que ça marche partout.
const SpeechRecognitionAPI = window.SpeechRecognition || window.webkitSpeechRecognition;
let activeDictation = null; // { recognition, btn }
function toggleDictation(btn, textarea) {
  if (!SpeechRecognitionAPI) { toast("Dictée vocale non supportée sur ce navigateur/appareil (fonctionne sur Chrome, y compris sur Android)."); return; }
  if (activeDictation && activeDictation.btn === btn) { activeDictation.recognition.stop(); return; }
  if (activeDictation) activeDictation.recognition.stop();
  const recognition = new SpeechRecognitionAPI();
  recognition.lang = "fr-FR"; recognition.continuous = true; recognition.interimResults = true;
  const baseText = textarea.value.trim() ? textarea.value.trim() + " " : "";
  let finalText = "";
  recognition.onresult = (e) => {
    let interim = "";
    for (let i = e.resultIndex; i < e.results.length; i++) {
      const transcript = e.results[i][0].transcript;
      if (e.results[i].isFinal) finalText += transcript + " ";
      else interim += transcript;
    }
    textarea.value = (baseText + finalText + interim).trim();
  };
  recognition.onerror = () => { toast("Erreur de dictée — réessaie, ou vérifie l'autorisation du micro."); };
  recognition.onend = () => {
    btn.classList.remove("dictee-active");
    activeDictation = null;
    textarea.dispatchEvent(new Event("blur"));
  };
  try {
    recognition.start();
    btn.classList.add("dictee-active");
    activeDictation = { recognition, btn };
    toast("Dictée activée — parle, l'application écrit ce que tu dis.");
  } catch { toast("Impossible de démarrer la dictée."); }
}

// Lecture sérieuse d'un tableau entier (sélectionné dans Manifestations ou Réunions),
// une fiche après l'autre, sans précipitation.
function readAllAloud(list, toSpeechFn, emptyMsg) {
  if (!list.length) { toast(emptyMsg); return; }
  const full = `Bonjour, on commence la lecture du tableau, ${list.length} fiche${list.length>1?"s":""}. ` +
    list.map((item, i) => `Fiche ${i+1}. ${toSpeechFn(item)}`).join(" ");
  speak(full);
}
function manifToSpeech(m) {
  const ct = confirmTag(m);
  return `${ct.label} — ${m.titre || "sans titre"} — partenaire ${m.partenaire || "non précisé"} — ` +
    `département ${m.departement || "non précisé"} — statut ${(STATUTS[m.statut]||{}).label || m.statut} — ` +
    `date de dépôt ${fmtDate(m.dateDepot)}.`;
}
$("#manifReadAllBtn").addEventListener("click", () => readAllAloud(state.manifs, manifToSpeech, "Aucune manifestation à lire."));

// Colonnes à lire à voix haute, au choix (le titre reste toujours lu) — au lieu
// d'un simple interrupteur "court / tout".
const VOCAL_COL_CHOICES = [
  { id: "coordonnateur", label: "Coordonnateur" },
  { id: "partenaire", label: "Partenaire" },
  { id: "pays", label: "Pays" },
  { id: "dates", label: "Dates (réunion/dépôt)" },
  { id: "resultat", label: "Résultat" },
];
state.settings.vocalCols = state.settings.vocalCols || ["coordonnateur"];
// Genre deviné automatiquement à partir du prénom (plus de case M./Mme à cocher à la main).
// Liste des prénoms féminins connus — à l'affichage comme à l'oral, le reste est
// annoncé au masculin par défaut (et la liste s'étoffe si un nom n'est pas reconnu).
const FEMALE_FIRST_NAMES = new Set([
  "penda", "mama", "oumy", "fatima", "fatou", "fatoumata", "aminata", "awa", "khady",
  "astou", "aida", "mariama", "ndeye", "coumba", "marieme", "mareme", "bineta", "fama",
  "rokhaya", "yacine", "seynabou", "dieynaba", "adja", "ramatoulaye", "sokhna", "anta",
]);
function stripAccentsLower(s) {
  return (s || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}
function civiliteWord(r) {
  const name = r && r.coordonnateur;
  if (!name) return "";
  const first = stripAccentsLower(name).trim().split(/\s+/)[0] || "";
  return FEMALE_FIRST_NAMES.has(first) ? "Madame" : "Monsieur";
}
// Lecture d'une fiche selon les colonnes choisies — le titre est toujours lu.
function reunionRowSpeech(r) {
  const cols = state.settings.vocalCols;
  const parts = [reunionDossierLabel(r)];
  if (cols.includes("coordonnateur") && r.coordonnateur) {
    const civ = civiliteWord(r);
    parts.push(civ ? `${civ} ${r.coordonnateur}, c'est à vous.` : `coordonnateur ${r.coordonnateur}.`);
  }
  if (cols.includes("partenaire") && r.partenaire) parts.push(`partenaire ${r.partenaire}.`);
  if (cols.includes("pays") && r.pays) parts.push(`pays ${r.pays}.`);
  if (cols.includes("dates")) parts.push(`date de réunion ${fmtDate(r.dateReunion)}, date de dépôt ${fmtDate(r.dateDepot)}.`);
  if (cols.includes("resultat") && r.resultat) parts.push(`résultat : ${RESULTAT_LABELS[r.resultat]}.`);
  return parts.join(" ");
}
// Par défaut, « Lire ce tableau » ne lit que le Titre MI et le Coordonnateur —
// l'essentiel pour suivre à l'oreille — avec une option pour tout lire si besoin.
function reunionToSpeechShort(r) { return reunionRowSpeech(r); }
function reunionToSpeech(r) {
  const resp = state.deptResponsables[r.departement] || "non précisé";
  return `Réunion ${r.numero || 1} — ${reunionDossierLabel(r)} — département ${r.departement || "non précisé"} — partenaire ${r.partenaire || "non précisé"} — ` +
    `date de réunion ${fmtDate(r.dateReunion)} — date de dépôt ${fmtDate(r.dateDepot)} — responsable ${resp}. ` +
    (r.notes ? `Observation : ${r.notes}.` : "Aucune observation enregistrée pour l'instant.");
}
// Lecture "intelligente" d'un dossier : annonce SEULEMENT la réunion du jour — la
// première pas encore cochée "Lu" (les réunions déjà traitées sont cochées, donc
// ignorées) — sans repartir depuis Réunion 1 à chaque fois. Le contenu lu suit les
// mêmes cases "Lire aussi" que le reste de l'appli (coordonnateur par défaut), pour que
// Mamadou règle lui-même ce qui est annoncé plutôt que d'avoir un contenu fixe.
function speakDossier(groupKey) {
  const rows = state.reunions.filter(o => dossierGroupKey(o) === groupKey).sort((a, b) => (+a.numero||0) - (+b.numero||0));
  if (!rows.length) { toast("Dossier introuvable."); return; }
  const r0 = rows[0];
  const titre = reunionDossierLabel(r0);
  if (r0.boucle) { speak(`Dossier, ${titre}. Ce dossier est bouclé.`); return; }
  const next = rows.find(r => !r.lu);
  if (!next) { speak(`Dossier, ${titre}. Toutes les réunions ont déjà été traitées.`); return; }
  const cols = state.settings.vocalCols;
  const parts = [`Dossier, ${titre}.`];
  if (cols.includes("coordonnateur") && next.coordonnateur) {
    const civ = civiliteWord(next);
    parts.push(civ ? `${civ} ${next.coordonnateur}, c'est à vous.` : `Coordonnateur ${next.coordonnateur}.`);
  }
  if (cols.includes("partenaire") && next.partenaire) parts.push(`Partenaire ${next.partenaire}.`);
  if (cols.includes("pays") && next.pays) parts.push(`Pays ${next.pays}.`);
  if (cols.includes("dates")) parts.push(`Date de réunion ${fmtDate(next.dateReunion)}.`);
  if (cols.includes("resultat") && next.resultat) parts.push(`Résultat : ${RESULTAT_LABELS[next.resultat]}.`);
  speak(parts.join(" "));
}
function reunionCurrentList() { return state.reunions.filter(r => (r.departement || "DHA") === reunionDeptFilter); }
$("#reunionVoiceAllBtn").addEventListener("click", () => {
  const list = reunionCurrentList();
  const fn = state.settings.lireToutTableau ? reunionToSpeech : reunionToSpeechShort;
  readAllAloud(list, fn, "Aucune réunion à lire pour ce département.");
});
if ($("#reunionLireToutToggle")) $("#reunionLireToutToggle").checked = !!state.settings.lireToutTableau;
$("#reunionLireToutToggle")?.addEventListener("change", e => {
  state.settings.lireToutTableau = e.target.checked; saveSettings();
});
// Case à cocher pour choisir les colonnes lues, insérée juste après le menu "Tout lire".
(function initVocalColsUI() {
  const toggle = $("#reunionLireToutToggle"); if (!toggle) return;
  const wrap = toggle.closest("label") || toggle.parentElement;
  const box = document.createElement("div");
  box.className = "muted";
  box.style.cssText = "display:flex;flex-wrap:wrap;gap:8px;align-items:center;font-size:12.5px";
  box.innerHTML = `Lire aussi : ` + VOCAL_COL_CHOICES.map(c =>
    `<label style="display:flex;align-items:center;gap:3px"><input type="checkbox" data-vocalcol="${c.id}" ${state.settings.vocalCols.includes(c.id) ? "checked" : ""}> ${c.label}</label>`
  ).join("");
  wrap?.parentElement?.appendChild(box);
  box.querySelectorAll("[data-vocalcol]").forEach(cb => {
    cb.addEventListener("change", () => {
      const id = cb.dataset.vocalcol;
      state.settings.vocalCols = cb.checked
        ? [...new Set([...state.settings.vocalCols, id])]
        : state.settings.vocalCols.filter(x => x !== id);
      saveSettings();
    });
  });
})();

// Taille du texte du tableau Réunions (accessibilité, ex. personnes âgées) : une simple
// classe sur le conteneur, tout le reste suit par em/héritage en CSS — donc ça grossit
// "intelligemment" (tout reste aligné, rien ne se chevauche, ça se réorganise tout seul).
state.settings.reunionTextSize = state.settings.reunionTextSize || "normal";
function applyReunionTextSize() {
  const wrap = document.querySelector(".reunion-table-wrap"); if (!wrap) return;
  wrap.classList.remove("text-large", "text-xlarge");
  if (state.settings.reunionTextSize === "large") wrap.classList.add("text-large");
  if (state.settings.reunionTextSize === "xlarge") wrap.classList.add("text-xlarge");
}
if ($("#reunionTextSizeSel")) $("#reunionTextSizeSel").value = state.settings.reunionTextSize;
applyReunionTextSize();
$("#reunionTextSizeSel")?.addEventListener("change", e => {
  state.settings.reunionTextSize = e.target.value; saveSettings(); applyReunionTextSize();
});

// Lecture séquentielle "fiche par fiche" en réunion : si quelqu'un est en retard ou
// qu'on doit y revenir, on ne coche pas "Lu" — l'application repassera dessus au
// tour suivant au lieu de l'oublier définitivement.
let reunionVoiceCursor = null;
$("#reunionVoiceNextBtn")?.addEventListener("click", () => {
  const list = reunionCurrentList().filter(r => !r.lu);
  if (!list.length) { toast("Tout le monde a déjà été lu pour ce département."); return; }
  let idx = 0;
  if (reunionVoiceCursor) {
    const prevIdx = list.findIndex(r => r.id === reunionVoiceCursor);
    idx = prevIdx === -1 ? 0 : (prevIdx + 1) % list.length;
  }
  const r = list[idx];
  reunionVoiceCursor = r.id;
  speak(reunionRowSpeech(r));
  toast(`Lecture : ${reunionDossierLabel(r)}${r.coordonnateur ? " — " + r.coordonnateur : ""}. Coche « Lu » une fois fait, sinon on y revient au prochain tour.`);
});
$("#reunionVoiceResetBtn")?.addEventListener("click", () => {
  reunionCurrentList().forEach(r => { r.lu = false; });
  reunionVoiceCursor = null;
  saveReunions(); renderReunionList();
  toast("Lecture réinitialisée pour ce département — tout redevient « non lu ».");
});
$("#voiceBtn").addEventListener("click", () => {
  // Lit l'écran actuellement affiché (résumé des alertes sur l'accueil, ou le tableau des réunions)
  const active = $$(".nav-btn").find(b => b.classList.contains("active"))?.dataset.view;
  if (active === "reunions") { $("#reunionVoiceAllBtn").click(); return; }
  const alerts = computeAlerts();
  speak(alerts.length ? `Tu as ${alerts.length} alerte${alerts.length>1?"s":""}. ${alerts.map(a=>a.title).join(". ")}` : "Aucune alerte pour le moment.");
});

/* ============================================================
   DOCUMENTS
   ============================================================ */
function todayFr() { return new Date().toLocaleDateString("fr-FR", { day: "2-digit", month: "long", year: "numeric" }); }

// La décharge reprend le vrai modèle papier de Soned Afrique : un bandeau logo,
// un tableau Nom du groupement / Titre des Projets / Date / Adresse, et une seule
// zone de signature en bas — celle du destinataire (le client), jamais celle de
// Mamadou ni celle d'un directeur. Elle n'est jamais "physique" ou "électronique" :
// c'est un seul document, qu'on peut ensuite imprimer ou télécharger.
function buildDechargePdf(opts) {
  // opts: { groupement, titre, date, adresse, signatureDataUrl }
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF();
  const PW = 210;
  const ML = 16, MR = 16, CW = PW - ML - MR;

  // --- En-tête : logo + raison sociale, comme sur le vrai document ---
  try { doc.addImage(SONED_LOGO, "PNG", ML, 14, 20, 20); } catch {}
  doc.setTextColor(20,20,20);
  doc.setFontSize(19); doc.setFont(undefined, "bold"); doc.text("SONED-Afrique", ML + 24, 24);
  doc.setFont(undefined, "normal"); doc.setFontSize(8.3);
  doc.text("Société Internationale d'Ingénierie et d'Études de Développement en Afrique", ML + 24, 29.5);
  doc.setFontSize(8); doc.text("Certifiée ISO 9001 : 2015", ML + 24, 33.5);
  doc.setDrawColor(11,61,28); doc.setLineWidth(0.6); doc.line(ML, 40, PW - MR, 40);

  let y = 50;
  // --- Bandeau titre ---
  doc.setFillColor(40,40,40); doc.rect(ML, y, CW, 9, "F");
  doc.setTextColor(255,255,255); doc.setFont(undefined, "bold"); doc.setFontSize(12.5);
  doc.text("DECHARGE", ML + CW / 2, y + 6.3, { align: "center" });
  doc.setTextColor(20,20,20); doc.setFont(undefined, "normal");
  y += 9;

  // --- Tableau d'informations (reprend exactement les champs du modèle papier) ---
  const labelW = 46;
  const rows = [
    ["Nom du groupement", opts.groupement || "____________________________"],
    ["Titre des Projets", opts.titre || "____________________________"],
    ["Date", opts.date ? fmtDate(opts.date) : "____________________________"],
    ["Adresse", opts.adresse || "____________________________"],
  ];
  doc.setFontSize(10.3);
  rows.forEach(([label, value]) => {
    const valueLines = doc.splitTextToSize(value, CW - labelW - 8);
    const rowH = Math.max(12, valueLines.length * 5.4 + 6);
    doc.setDrawColor(40,40,40); doc.setLineWidth(0.3);
    doc.rect(ML, y, CW, rowH);
    doc.line(ML + labelW, y, ML + labelW, y + rowH);
    doc.setFont(undefined, "normal"); doc.text(label, ML + 3, y + 7);
    doc.text(valueLines, ML + labelW + 4, y + 7);
    y += rowH;
  });
  y += 18;

  // --- Signature : celle du destinataire (le client), jamais celle de Mamadou ---
  doc.setFontSize(10.5);
  doc.text("Signature", ML, y);
  const sigW = CW;
  if (opts.signatureDataUrl) {
    doc.addImage(opts.signatureDataUrl, "PNG", ML, y + 4, sigW, 26);
    doc.setDrawColor(200,200,200); doc.rect(ML, y + 4, sigW, 26);
  } else {
    doc.setDrawColor(170,170,170); doc.rect(ML, y + 4, sigW, 26);
    doc.setFontSize(8.5); doc.setTextColor(130,130,130);
    doc.text("à faire signer par le destinataire après impression", ML + 3, y + 36);
    doc.setTextColor(20,20,20);
  }

  doc.setFontSize(8); doc.setTextColor(140,140,140);
  doc.text("Soned Afrique — document généré depuis l'application Suivi MI", ML, 287);
  return doc;
}
function printPdf(doc) {
  // Ouvre le PDF dans un nouvel onglet et lance directement l'impression.
  const blobUrl = doc.output("bloburl");
  const win = window.open(blobUrl, "_blank");
  if (win) win.addEventListener("load", () => { try { win.print(); } catch {} });
  else toast("Autorise les fenêtres pop-up pour imprimer directement, sinon télécharge puis imprime.");
}
// Case d'import de signature (pas de dessin à la main) : on clique dessus, ça ouvre
// directement les fichiers du téléphone/ordinateur, avec un réglage pour l'éclaircir.
function sigImportBoxHtml(prefix) {
  return `
    <div class="sig-import-box" id="${prefix}_box">
      <div class="sig-import-placeholder" id="${prefix}_placeholder">📎 Cliquer pour importer une signature</div>
      <img id="${prefix}_preview" class="sig-import-preview hidden">
      <input type="file" id="${prefix}_file" accept="image/*" class="hidden">
    </div>
    <div class="form-row" id="${prefix}_brightnessRow" style="display:none">
      <label>Éclaircir la signature</label>
      <input type="range" id="${prefix}_brightness" min="80" max="180" value="100">
    </div>
    <div class="row-btns" id="${prefix}_actions" style="display:none">
      <button class="btn btn-outline btn-sm" type="button" id="${prefix}_clearBtn">Retirer</button>
      ${prefix === "sig" ? `<button class="btn btn-outline btn-sm" type="button" id="sig_useDefaultBtn">Utiliser ma signature par défaut</button>` : ""}
    </div>`;
}
function bindSigImportBox(prefix) {
  const box = $(`#${prefix}_box`), placeholder = $(`#${prefix}_placeholder`), preview = $(`#${prefix}_preview`);
  const fileInput = $(`#${prefix}_file`), brightnessRow = $(`#${prefix}_brightnessRow`), brightness = $(`#${prefix}_brightness`);
  const actions = $(`#${prefix}_actions`), clearBtn = $(`#${prefix}_clearBtn`);
  let rawDataUrl = null;
  function show() {
    placeholder.classList.add("hidden"); preview.classList.remove("hidden");
    brightnessRow.style.display = ""; actions.style.display = "";
    preview.style.filter = `brightness(${brightness.value}%)`;
  }
  function setImage(dataUrl) { rawDataUrl = dataUrl; preview.src = dataUrl; show(); }
  box.addEventListener("click", e => { if (e.target === clearBtn) return; fileInput.click(); });
  fileInput.addEventListener("change", e => {
    const file = e.target.files[0]; if (!file) return;
    const reader = new FileReader();
    reader.onload = ev => setImage(ev.target.result);
    reader.readAsDataURL(file);
  });
  brightness.addEventListener("input", () => { preview.style.filter = `brightness(${brightness.value}%)`; });
  clearBtn.addEventListener("click", () => {
    rawDataUrl = null; preview.classList.add("hidden"); placeholder.classList.remove("hidden");
    brightnessRow.style.display = "none"; actions.style.display = "none"; fileInput.value = "";
  });
  return {
    setImage,
    getDataUrl() {
      if (!rawDataUrl) return null;
      // On applique l'éclaircissement directement sur l'image (pas seulement en aperçu CSS)
      // pour que le PDF généré corresponde bien à ce qui est affiché.
      const canvas = document.createElement("canvas");
      const img = preview;
      canvas.width = img.naturalWidth || 300; canvas.height = img.naturalHeight || 150;
      const ctx = canvas.getContext("2d");
      ctx.filter = `brightness(${brightness.value}%)`;
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      return canvas.toDataURL("image/png");
    },
  };
}
function dechargeInfoFieldsHtml() {
  return `
    <div class="form-row"><label>Nom du groupement</label><input id="dch_groupement" placeholder="Ex. SONED-Afrique" value="SONED-Afrique"></div>
    <div class="form-row"><label>Titre des Projets</label><textarea id="dch_titre" rows="2" placeholder="Intitulé complet du projet/dossier"></textarea></div>
    <div class="form-row"><label>Date</label><input type="date" id="dch_date"></div>
    <div class="form-row"><label>Adresse (destinataire)</label><textarea id="dch_adresse" rows="3" placeholder="À l'attention de : Nom, fonction, adresse, téléphone..."></textarea></div>`;
}
function readDechargeInfo() {
  return {
    groupement: $("#dch_groupement").value.trim(), titre: $("#dch_titre").value.trim(),
    date: $("#dch_date").value, adresse: $("#dch_adresse").value.trim(),
  };
}
$("#dechargeBtn").addEventListener("click", () => {
  openModal(`
    <h3>Décharge</h3>
    <p class="muted">Réponds à ces quelques questions avant de générer le document — exactement comme le modèle papier de Soned Afrique.</p>
    ${dechargeInfoFieldsHtml()}
    <p class="muted" style="margin-top:10px">La signature en bas est celle du destinataire (le client), pas la tienne. Si tu as déjà une signature scannée de sa part, importe-la ; sinon, imprime et fais signer à la main.</p>
    ${sigImportBoxHtml("sig")}
    <div class="modal-actions">
      <button class="btn btn-primary btn-block" id="dch_downloadBtn">Télécharger le PDF</button>
      <button class="btn btn-outline btn-block" id="dch_printBtn">Imprimer directement</button>
    </div>`);
  const sig = bindSigImportBox("sig");
  function buildCurrentPdf() {
    const info = readDechargeInfo();
    return { doc: buildDechargePdf({ ...info, signatureDataUrl: sig.getDataUrl() }), info };
  }
  $("#dch_downloadBtn").onclick = () => {
    const { doc, info } = buildCurrentPdf();
    doc.save(`Decharge-Suivi-MI.pdf`);
    logJournal("decharge_generee", `Décharge générée : ${info.titre || "(sans titre)"} (${info.groupement || "—"})`);
    closeModal();
  };
  $("#dch_printBtn").onclick = () => {
    const { doc, info } = buildCurrentPdf();
    printPdf(doc);
    logJournal("decharge_generee", `Décharge imprimée : ${info.titre || "(sans titre)"} (${info.groupement || "—"})`);
    closeModal();
  };
});

/* -------- Génération de document à partir d'une référence -------- */
const DOC_TEMPLATES = {
  nouvelle_offre: (ctx) => `Objet : Nouvelle manifestation d'intérêt — ${ctx.titre || "[titre]"}

Madame, Monsieur,

Nous avons l'honneur de porter à votre connaissance une nouvelle manifestation d'intérêt concernant ${ctx.partenaire || "[partenaire]"}, intéressant le département ${ctx.departement || "[département]"}.

${ctx.reference ? "Pour rappel du contexte :\n" + ctx.reference + "\n\n" : ""}Nous restons à votre disposition pour tout complément d'information.

Cordialement,`,
  relance: (ctx) => `Objet : Relance — ${ctx.titre || "[titre]"}

Madame, Monsieur,

Faisant suite à notre précédent échange concernant ${ctx.titre || "[titre]"} avec ${ctx.partenaire || "[partenaire]"}, nous nous permettons de revenir vers vous afin de connaître l'état d'avancement de ce dossier.

${ctx.reference ? ctx.reference + "\n\n" : ""}Nous vous remercions par avance de votre retour.

Cordialement,`,
  reponse_positive: (ctx) => `Objet : Confirmation — ${ctx.titre || "[titre]"}

Madame, Monsieur,

C'est avec satisfaction que nous vous confirmons l'intérêt de Soned Afrique pour ${ctx.titre || "[titre]"}, en lien avec ${ctx.partenaire || "[partenaire]"}.

${ctx.reference ? ctx.reference + "\n\n" : ""}Nous restons à votre entière disposition pour la suite du processus.

Cordialement,`,
  reponse_negative: (ctx) => `Objet : Réponse — ${ctx.titre || "[titre]"}

Madame, Monsieur,

Nous vous remercions pour cette opportunité concernant ${ctx.titre || "[titre]"}. Après étude, Soned Afrique ne sera malheureusement pas en mesure d'y donner suite à ce stade.

${ctx.reference ? ctx.reference + "\n\n" : ""}Nous espérons pouvoir collaborer sur de prochaines opportunités.

Cordialement,`,
  interet_offre: (ctx) => `Objet : Intérêt pour une offre — ${ctx.titre || "[titre]"}

Madame, Monsieur,

Nous avons pris connaissance de l'offre concernant ${ctx.titre || "[titre]"}, publiée par ${ctx.partenaire || "[partenaire]"}, et Soned Afrique souhaite manifester son intérêt pour y participer (département ${ctx.departement || "[département]"}).

${ctx.reference ? "Éléments de référence :\n" + ctx.reference + "\n\n" : ""}Nous restons à votre disposition pour toute précision complémentaire.

Cordialement,`,
  depot_dossier: (ctx) => `Objet : Dépôt du dossier — ${ctx.titre || "[titre]"}

Madame, Monsieur,

Nous vous transmettons par la présente le dossier complet de Soned Afrique pour ${ctx.titre || "[titre]"}, concernant ${ctx.partenaire || "[partenaire]"}.

${ctx.reference ? ctx.reference + "\n\n" : ""}Nous vous remercions de nous confirmer la bonne réception de ce dépôt.

Cordialement,`,
  compte_rendu: (ctx) => `Objet : Compte rendu — ${ctx.titre || "[titre]"}

Date : ${todayFr()}
Participants : ${ctx.nom || "Mamadou Fall"}
Partenaire : ${ctx.partenaire || "[partenaire]"}
Département : ${ctx.departement || "[département]"}

${ctx.reference ? "Éléments de contexte :\n" + ctx.reference + "\n\n" : ""}Décisions prises : [à compléter]
Prochaines étapes : [à compléter]

Compte rendu rédigé par ${ctx.nom || "Mamadou Fall"}.`,
};
const DOC_TYPE_LABELS = {
  nouvelle_offre: "Nouvelle offre", relance: "Relance", reponse_positive: "Réponse positive",
  reponse_negative: "Réponse négative", interet_offre: "Intérêt pour une offre vue",
  depot_dossier: "Dépôt du dossier", compte_rendu: "Compte rendu de réunion",
};
// Assistant pas-à-pas : une question à la fois. Deux chemins possibles : guidé
// (modèle + questions), ou rédaction manuelle (le texte est le sien). Dans les
// deux cas, une dernière question propose — en coches, toutes optionnelles —
// qui doit signer : le directeur, le client, et/ou lui-même.
function dgStepsFor(ctx) {
  const common = [
    { key: "mode", label: "Comment veux-tu générer ce document ?", type: "select",
      options: [["guide", "Assistant pas à pas (je réponds aux questions)"], ["manuel", "Rédaction manuelle (j'écris moi-même le texte)"]] },
  ];
  const guide = [
    { key: "type", label: "Quel type de document veux-tu générer ?", type: "select",
      options: Object.entries(DOC_TYPE_LABELS) },
    { key: "titre", label: "Quel est le titre de la manifestation / du dossier ?", type: "text" },
    { key: "partenaire", label: "Quel est le partenaire concerné ?", type: "text" },
    { key: "departement", label: "Quel département est concerné ? (DHA, DGR, DIGC, DIED...)", type: "text" },
    { key: "reference", label: "As-tu un document de référence à te baser dessus ? (optionnel — dépose un .txt/.docx ou colle un extrait)", type: "reference" },
  ];
  const manuel = [
    { key: "objet", label: "Objet du document", type: "text" },
    { key: "departement", label: "Quel département est concerné ? (DHA, DGR, DIGC, DIED...) (optionnel)", type: "text" },
    { key: "corps", label: "Écris ici le texte du document, comme tu le veux", type: "longtext" },
  ];
  const signature = [
    { key: "signataires", label: "Qui doit signer ce document ? (tout est optionnel)", type: "signature" },
  ];
  return common.concat(ctx.mode === "manuel" ? manuel : ctx.mode ? guide : [], ctx.mode ? signature : []);
}
function buildSignatureBlock(ctx) {
  const parts = [];
  if (ctx.sigMoi) parts.push(`_____________________________\nMamadou Fall${state.settings.monEmail ? "\n" + state.settings.monEmail : ""}`);
  if (ctx.sigDirecteur) parts.push("_____________________________\nLe Directeur");
  if (ctx.sigClient) parts.push("_____________________________\nLe Client / Partenaire");
  return parts.length ? "\n\n" + parts.join("\n\n") : "";
}
function openDocGenWizard(presetType) {
  const ctx = { nom: "Mamadou Fall" };
  let step = 0;
  if (presetType) { ctx.mode = "guide"; ctx.type = presetType; step = 2; }
  function steps() { return dgStepsFor(ctx); }
  function render() {
    const all = steps();
    const s = all[step];
    let fieldHtml = "";
    if (s.type === "select") {
      fieldHtml = `<select id="dg_input">${s.options.map(([v,l]) => `<option value="${v}">${escapeHtml(l)}</option>`).join("")}</select>`;
    } else if (s.type === "reference") {
      fieldHtml = `
        <input type="file" id="dg_file" accept=".txt,.docx">
        <p class="muted" style="margin:6px 0">Le .txt et le .docx sont lus automatiquement ; pour un .pdf, colle le texte utile.</p>
        <textarea id="dg_input" rows="4" placeholder="Colle ici un extrait si besoin..."></textarea>`;
    } else if (s.type === "longtext") {
      fieldHtml = `<textarea id="dg_input" rows="8" placeholder="Ton texte..."></textarea>`;
    } else if (s.type === "signature") {
      fieldHtml = `
        <div class="form-row"><label><input type="checkbox" id="dg_sigMoi" ${ctx.sigMoi ? "checked" : ""}> Moi (Mamadou Fall)</label></div>
        <div class="form-row"><label><input type="checkbox" id="dg_sigDirecteur" ${ctx.sigDirecteur ? "checked" : ""}> Le directeur</label></div>
        <div class="form-row"><label><input type="checkbox" id="dg_sigClient" ${ctx.sigClient ? "checked" : ""}> Le client</label></div>`;
    } else {
      fieldHtml = `<input id="dg_input" placeholder="Ta réponse...">`;
    }
    openModal(`
      <h3>Générer un document</h3>
      <p class="muted">Étape ${step + 1} / ${all.length}</p>
      <div class="form-row"><label>${escapeHtml(s.label)}</label>${fieldHtml}</div>
      <div class="modal-actions">
        ${step > 0 ? `<button class="btn btn-outline" id="dg_backBtn">Précédent</button>` : ""}
        <button class="btn btn-primary btn-block" id="dg_nextBtn">${step === all.length - 1 ? "Générer le document" : "Suivant"}</button>
      </div>`);
    if (s.type === "reference") {
      $("#dg_file").addEventListener("change", async e => {
        const file = e.target.files[0]; if (!file) return;
        if (file.name.endsWith(".txt")) {
          const reader = new FileReader();
          reader.onload = ev => { $("#dg_input").value = ev.target.result.slice(0, 2000); };
          reader.readAsText(file);
        } else if (file.name.endsWith(".docx")) {
          try {
            const zip = await JSZip.loadAsync(file);
            const xml = await zip.file("word/document.xml").async("string");
            const text = xml.replace(/<w:p[ >]/g, "\n$&").replace(/<[^>]+>/g, "").replace(/\n{2,}/g, "\n").trim();
            $("#dg_input").value = text.slice(0, 2000);
            toast("Texte extrait du .docx (mise en forme non conservée).");
          } catch { toast("Impossible de lire ce .docx — colle le texte à la main."); }
        } else {
          toast("Seuls .txt et .docx sont lus automatiquement.");
        }
      });
    }
    if (s.type !== "signature" && s.key in ctx) $("#dg_input").value = ctx[s.key];
    $("#dg_nextBtn").onclick = () => {
      if (s.type === "signature") {
        ctx.sigMoi = $("#dg_sigMoi").checked; ctx.sigDirecteur = $("#dg_sigDirecteur").checked; ctx.sigClient = $("#dg_sigClient").checked;
      } else {
        ctx[s.key] = $("#dg_input").value.trim();
        if (s.key === "departement" && ctx.mode === "guide") {
          const sug = suggestMailTypeFor(ctx.departement);
          if (sug && sug.type !== ctx.type) {
            toast(`D'après l'historique, les mails pour ${ctx.departement} sont le plus souvent du type « ${DOC_TYPE_LABELS[sug.type] || sug.type} » (${sug.count} fois).`);
          }
        }
      }
      if (step === steps().length - 1) { finish(); } else { step++; render(); }
    };
    if (step > 0) $("#dg_backBtn").onclick = () => { step--; render(); };
  }
  function finish() {
    const label = ctx.mode === "manuel" ? (ctx.objet || "Document manuel") : DOC_TYPE_LABELS[ctx.type];
    let text = ctx.mode === "manuel"
      ? `Objet : ${ctx.objet || "[objet]"}\n\n${ctx.corps || ""}`
      : DOC_TEMPLATES[ctx.type](ctx);
    text += buildSignatureBlock(ctx);
    logJournal("document_genere", `Document généré : ${label} — ${ctx.titre || ctx.objet || "(sans titre)"}`);
    openModal(`
      <h3>${escapeHtml(label)}</h3>
      <div class="doc-preview">${escapeHtml(text)}</div>
      <div class="row-btns">
        <button class="btn btn-outline btn-sm" id="dg_copyBtn">Copier</button>
        <button class="btn btn-outline btn-sm" id="dg_mailBtn">Envoyer par mail</button>
        <button class="btn btn-outline btn-sm" id="dg_restartBtn">Recommencer</button>
      </div>`);
    $("#dg_copyBtn").onclick = () => { navigator.clipboard.writeText(text); toast("Texte copié."); };
    $("#dg_mailBtn").onclick = () => {
      const lines = text.split("\n");
      const subject = lines[0].replace(/^Objet\s*:\s*/i, "");
      // Si un département reconnu a été renseigné, le chef et les employés de ce
      // département sont automatiquement proposés en destinataires (en copie : ta
      // responsable + les 3 autres chefs, par sécurité en cas d'erreur de département).
      const { to, cc } = departmentMailRecipients(ctx.departement);
      window.location.href = `mailto:${encodeURIComponent(to)}?cc=${encodeURIComponent(cc)}&subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(lines.slice(1).join("\n").trim())}`;
      logMailSent(ctx.mode === "guide" ? ctx.type : "manuel", ctx.departement);
    };
    $("#dg_restartBtn").onclick = () => { step = 0; render(); };
  }
  render();
}
$("#docGenBtn").addEventListener("click", () => openDocGenWizard());
$("#wantDepotBtn").addEventListener("click", () => openDocGenWizard());
$("#wantSigneBtn").addEventListener("click", () => { $("#dechargeBtn").click(); });

/* -------- Reconnaissance intelligente (image → Claude) -------- */
$("#imgAnalyzeBtn").addEventListener("click", () => {
  openModal(`
    <h3>Reconnaissance intelligente</h3>
    <p class="muted">L'application ne contacte aucun serveur, elle ne peut donc pas analyser l'image toute seule. Dépose l'image, puis ouvre Claude pour l'analyser — le texte de la question est déjà prêt, copié dans ton presse-papiers.</p>
    <div class="form-row"><label>Image de la manifestation</label><input type="file" id="ia_file" accept="image/*"></div>
    <div id="ia_preview" style="margin:10px 0"></div>
    <button class="btn btn-primary btn-block" id="ia_openClaudeBtn">Copier la question et ouvrir Claude</button>
    <p class="muted" style="margin-top:10px">Dans Claude, joins l'image puis colle la question. Une fois la réponse obtenue, reviens ici :</p>
    <button class="btn btn-outline btn-block" id="ia_newFicheBtn">Créer la fiche manuellement avec le résultat</button>`);
  $("#ia_file").addEventListener("change", e => {
    const file = e.target.files[0]; if (!file) return;
    const reader = new FileReader();
    reader.onload = ev => { $("#ia_preview").innerHTML = `<img src="${ev.target.result}" style="max-width:100%;border-radius:10px">`; };
    reader.readAsDataURL(file);
  });
  $("#ia_openClaudeBtn").onclick = () => {
    const prompt = "Voici la photo d'une manifestation d'intérêt. Peux-tu en extraire et bien souligner : le titre à mettre, le partenaire, la date limite de dépôt, le département concerné (DHA, DGR, DIGC ou DIED), et me dire si cette offre semble adaptée à Soned Afrique et pourquoi ? Réponds sous forme de liste simple.";
    navigator.clipboard.writeText(prompt).catch(()=>{});
    window.open("https://claude.ai/new", "_blank");
    toast("Question copiée — colle-la dans Claude avec l'image.");
  };
  $("#ia_newFicheBtn").onclick = () => { closeModal(); openManifForm(); };
});

/* -------- Vérifier un document (détecteur, avant envoi) -------- */
$("#docCheckBtn").addEventListener("click", () => {
  openModal(`
    <h3>Vérifier un document</h3>
    <p class="muted">L'application ne peut pas analyser un fichier toute seule (pas de serveur). Elle prépare la question ci-dessous : ouvre Claude, joins le rapport reçu, colle la question, et tu sauras s'il manque une signature ou s'il y a une erreur avant de l'envoyer.</p>
    <button class="btn btn-primary btn-block" id="dc_openClaudeBtn">Copier la question et ouvrir Claude</button>`);
  $("#dc_openClaudeBtn").onclick = () => {
    const prompt = "Voici un rapport/document que je dois vérifier avant de l'envoyer (je ne suis pas l'auteur, je dois juste le contrôler). Peux-tu vérifier : s'il manque une signature, s'il y a des fautes ou incohérences, et si des informations importantes (titre, date, partenaire) semblent manquantes ou incorrectes ? Réponds sous forme de liste claire des problèmes trouvés, ou dis-moi si tout est correct.";
    navigator.clipboard.writeText(prompt).catch(()=>{});
    window.open("https://claude.ai/new", "_blank");
    toast("Question copiée — colle-la dans Claude avec le document à vérifier.");
  };
});

/* -------- Quel mail veux-tu envoyer ? -------- */
const MAIL_TYPES = [
  { key: "ami_jour", label: "AMI du jour — demander aux chefs de département si c'est faisable",
    subject: "AMI du jour — avis sur faisabilité", templateKey: null },
  { key: "interet_offre", label: "Manifester un intérêt pour une offre vue", templateKey: "interet_offre" },
  { key: "depot_dossier", label: "Envoyer nos documents au client (dépôt du dossier)", templateKey: "depot_dossier" },
  { key: "compte_rendu", label: "Compte rendu de réunion", templateKey: "compte_rendu" },
  { key: "autre", label: "✨ Un autre mail (imprévu) — décris ce que tu veux dire", templateKey: null },
];
function openMailImprevu() {
  openModal(`
    <h3>Mail imprévu</h3>
    <p class="muted">Explique en quelques mots ce que tu veux dire, à qui c'est destiné, et pourquoi. Claude va rédiger le mail à ta place — tu n'as pas besoin de sortir de l'application pour chercher.</p>
    <div class="form-row"><label>Qu'est-ce que tu veux dire ?</label><textarea id="am_desc" rows="5" placeholder="Ex : je veux dire au partenaire X que le dossier est en retard parce que..."></textarea></div>
    <button class="btn btn-primary btn-block" id="am_genBtn">Copier la question et ouvrir Claude</button>`);
  $("#am_genBtn").onclick = () => {
    const desc = $("#am_desc").value.trim();
    if (!desc) { toast("Explique d'abord ce que tu veux dire."); return; }
    const prompt = `Rédige-moi un mail professionnel en français pour Soned Afrique, à partir de cette demande : "${desc}"\n\nRéponds uniquement avec le mail, en commençant obligatoirement par une première ligne \"Objet : ...\" puis une ligne vide puis le corps du mail (formule de politesse incluse), signé \"Mamadou Fall\".`;
    navigator.clipboard.writeText(prompt).catch(()=>{});
    window.open("https://claude.ai/new", "_blank");
    openModal(`
      <h3>Mail imprévu</h3>
      <p class="muted">Colle ici le mail que Claude a généré (avec la ligne « Objet : ... » si possible), puis choisis à qui l'envoyer.</p>
      <div class="form-row"><label>Texte du mail généré</label><textarea id="am_text" rows="8" placeholder="Objet : ...${"\n"}${"\n"}Bonjour,..."></textarea></div>
      <div class="form-row"><label>Email du destinataire</label><input id="am_to" type="email" placeholder="exemple@partenaire.com"></div>
      <button class="btn btn-primary btn-block" id="am_sendBtn">Ouvrir dans ma messagerie</button>`);
    $("#am_sendBtn").onclick = () => {
      const text = $("#am_text").value.trim();
      if (!text) { toast("Colle d'abord le mail généré par Claude."); return; }
      const to = $("#am_to").value.trim();
      const lines = text.split("\n");
      const hasSubjectLine = /^Objet\s*:/i.test(lines[0]);
      const subject = hasSubjectLine ? lines[0].replace(/^Objet\s*:\s*/i, "") : "Mail — Suivi MI";
      const body = hasSubjectLine ? lines.slice(1).join("\n").trim() : text;
      closeModal();
      window.location.href = `mailto:${encodeURIComponent(to)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
      logJournal("mail_imprevu", `Mail imprévu généré et envoyé${to ? ` à ${to}` : ""}`); renderJournal();
    };
  };
}
$("#mailTypeBtn").addEventListener("click", () => {
  openModal(`
    <h3>Quel mail veux-tu envoyer ?</h3>
    <div class="stack">${MAIL_TYPES.map(t => `<button class="btn btn-outline btn-block mail-type-opt" data-key="${t.key}" style="text-align:left">${escapeHtml(t.label)}</button>`).join("")}</div>`);
  $$(".mail-type-opt").forEach(btn => btn.addEventListener("click", () => {
    const type = MAIL_TYPES.find(t => t.key === btn.dataset.key);
    if (type.key === "autre") { openMailImprevu(); return; }
    if (type.key === "ami_jour") {
      // Liste les AMI (non confirmées) du jour, pour demander l'avis des chefs de département.
      const amis = state.manifs.filter(m => !CONFIRMED_STATUTS.includes(m.statut) && m.statut !== "ecartee");
      const body = amis.length
        ? amis.map(m => `• ${m.titre || "(sans titre)"} — ${m.partenaire || "—"} — département ${m.departement || "—"} — dépôt ${fmtDate(m.dateDepot)}`).join("\n")
        : "(aucune AMI à l'étude pour le moment)";
      // Les chefs des départements concernés sont automatiquement en destinataires,
      // leurs employés en copie — à partir de l'équipe par département enregistrée.
      const deptsConcernes = [...new Set(amis.map(m => m.departement).filter(d => DEPARTMENTS[d]))];
      const chefs = deptsConcernes.map(d => teamFor(d).chef?.email).filter(Boolean);
      const employes = deptsConcernes.flatMap(d => (teamFor(d).employes || []).map(e => e.email)).filter(Boolean);
      closeModal();
      window.location.href = `mailto:${encodeURIComponent(chefs.join(","))}?cc=${encodeURIComponent(employes.join(","))}&subject=${encodeURIComponent(type.subject)}&body=${encodeURIComponent(
        "Bonjour,\n\nPouvez-vous me dire si les AMI suivantes vous semblent faisables à étudier :\n\n" + body + "\n\nMerci de votre retour.\n\nCordialement,\nMamadou Fall"
      )}`;
      logJournal("mail_ami_jour", `Mail « AMI du jour » envoyé (${amis.length} AMI)`); renderJournal();
    } else {
      closeModal();
      openDocGenWizard(type.templateKey);
    }
  }));
});

/* -------- Je ne comprends pas une phrase -------- */
$("#clarifyBtn").addEventListener("click", () => {
  openModal(`
    <h3>Clarifier une phrase</h3>
    <div class="form-row"><label>Colle la phrase ou le passage à clarifier</label><textarea id="cl_text" rows="5" placeholder="Colle ici ce que tu ne comprends pas..."></textarea></div>
    <button class="btn btn-primary btn-block" id="cl_goBtn">Copier la question et ouvrir Claude</button>`);
  $("#cl_goBtn").onclick = () => {
    const txt = $("#cl_text").value.trim();
    if (!txt) { toast("Colle d'abord le texte à clarifier."); return; }
    const prompt = `Peux-tu m'expliquer simplement ce que veut dire ce passage, dans le contexte d'un suivi de manifestations d'intérêt pour Soned Afrique ?\n\n"${txt}"`;
    navigator.clipboard.writeText(prompt).catch(()=>{});
    window.open("https://claude.ai/new", "_blank");
    toast("Question copiée — colle-la dans Claude.");
  };
});

/* ============================================================
   RECHERCHE
   ============================================================ */
const SEARCH_LINKS = [
  { name: "dgMarket", url: "https://www.dgmarket.com/", sub: "Appels d'offres internationaux" },
  { name: "Le Soleil", url: "https://lesoleil.sn/", sub: "Avis d'appel d'offres nationaux (Sénégal)" },
  { name: "Banque mondiale", url: "https://projects.worldbank.org/en/projects-operations/procurement", sub: "Marchés et manifestations d'intérêt" },
  { name: "UEMOA — Marchés publics", url: "https://marchespublics.uemoa.int/", sub: "Afrique de l'Ouest (zone UEMOA)" },
  { name: "Banque africaine de développement (BAD)", url: "https://www.afdb.org/fr/projects-and-operations/procurement", sub: "Marchés et appels d'offres, Afrique" },
  { name: "UNGM", url: "https://www.ungm.org/", sub: "Marchés des Nations Unies, international" },
];
function renderSearchLinks() {
  $("#searchLinks").innerHTML = SEARCH_LINKS.map(l => `
    <div class="item-row" style="cursor:pointer" onclick="window.open('${l.url}','_blank')">
      <span class="item-dot dot-green"></span>
      <div class="item-main"><b>${escapeHtml(l.name)}</b><span>${escapeHtml(l.sub)}</span></div>
      <span class="chev">↗</span>
    </div>`).join("") + state.customLinks.map(l => `
    <div class="item-row custom-link-row">
      <span class="item-dot dot-blue" style="cursor:pointer" onclick="window.open('${l.url}','_blank')"></span>
      <div class="item-main" style="cursor:pointer" onclick="window.open('${l.url}','_blank')"><b>${escapeHtml(l.name)}</b><span>Lien personnel</span></div>
      <button class="icon-btn" onclick="removeCustomLink('${l.id}')" title="Retirer">🗑️</button>
    </div>`).join("");
}
window.removeCustomLink = function(id) {
  state.customLinks = state.customLinks.filter(l => l.id !== id);
  saveCustomLinks(); renderSearchLinks();
};
$("#searchAddLinkBtn").addEventListener("click", () => {
  openModal(`
    <h3>Ajouter mon lien</h3>
    <div class="form-row"><label>Nom</label><input id="cl_name" placeholder="Ex. portail d'un bailleur"></div>
    <div class="form-row"><label>Adresse (https://...)</label><input id="cl_url" placeholder="https://..."></div>
    <button class="btn btn-primary btn-block" id="cl_saveBtn">Enregistrer</button>`);
  $("#cl_saveBtn").onclick = () => {
    const name = $("#cl_name").value.trim(), url = $("#cl_url").value.trim();
    if (!name || !/^https?:\/\//.test(url)) { toast("Donne un nom et une adresse commençant par http(s)://"); return; }
    state.customLinks.push({ id: uid(), name, url });
    saveCustomLinks(); closeModal(); renderSearchLinks();
    toast("Lien ajouté.");
  };
});
$("#searchClaudeBtn").addEventListener("click", () => {
  openModal(`
    <h3>Question pour Claude</h3>
    <div class="form-row"><textarea id="sc_question" rows="4">Peux-tu me résumer les manifestations d'intérêt récentes concernant les secteurs suivants : eau, énergie, infrastructures, pour l'Afrique de l'Ouest ?</textarea></div>
    <button class="btn btn-primary btn-block" id="sc_goBtn">Copier et ouvrir Claude</button>`);
  $("#sc_goBtn").onclick = () => {
    navigator.clipboard.writeText($("#sc_question").value).catch(()=>{});
    window.open("https://claude.ai/new", "_blank");
    closeModal();
  };
});
// Raccourci : après avoir trouvé une offre sur un site de marchés (Banque mondiale,
// etc.), enregistrer directement une capture d'écran dans un nouveau dossier.
$("#searchCaptureBtn").addEventListener("click", () => {
  toast("Fais ta capture d'écran, puis colle-la (Ctrl+V) dans le formulaire.");
  openManifForm();
});

/* ============================================================
   BASE DE DONNÉES — anciens dossiers MI/AMI, recherches et partenaires/
   références. Une petite archive consultable et imprimable, séparée du
   suivi actif des Manifestations.
   ============================================================ */
const ARCHIVE_TYPES = { mi: "MI", ami: "AMI", recherche: "Recherche", partenaire: "Partenaire / Référence", autre: "Autre" };
function renderArchives() {
  const q = normalizeHeader($("#archiveSearch")?.value || "");
  const list = state.archivesMi.filter(a => !q ||
    [a.titre, ARCHIVE_TYPES[a.type], a.contact, a.notes].some(v => normalizeHeader(v).includes(q)));
  $("#archiveEmptyMsg").style.display = list.length ? "none" : "block";
  $("#archiveList").innerHTML = list.map(a => `
    <div class="card" data-archive="${a.id}">
      <span class="pill">${escapeHtml(ARCHIVE_TYPES[a.type] || "Autre")}</span>
      <b style="display:block;margin-top:4px">${escapeHtml(a.titre || "(sans titre)")}</b>
      <p class="muted" style="margin:4px 0">${a.contact ? "Contact : " + escapeHtml(a.contact) + " · " : ""}${a.date ? fmtDate(a.date) : ""}</p>
      ${a.notes ? `<p style="margin:4px 0;white-space:pre-wrap">${escapeHtml(a.notes)}</p>` : ""}
      <div class="row-btns">
        <button class="btn btn-outline btn-sm archive-edit" data-id="${a.id}">Modifier</button>
        <button class="btn btn-ghost btn-sm archive-del" data-id="${a.id}">Supprimer</button>
      </div>
    </div>`).join("");
  $$(".archive-edit").forEach(btn => btn.addEventListener("click", () => openArchiveForm(btn.dataset.id)));
  $$(".archive-del").forEach(btn => btn.addEventListener("click", () => {
    state.archivesMi = state.archivesMi.filter(a => a.id !== btn.dataset.id);
    saveArchivesMi(); renderArchives();
  }));
}
function openArchiveForm(id) {
  const a = id ? state.archivesMi.find(x => x.id === id) : null;
  openModal(`
    <h3>${a ? "Modifier" : "Ajouter"} un dossier / partenaire</h3>
    <div class="form-row"><label>Type</label>
      <select id="arc_type">${Object.entries(ARCHIVE_TYPES).map(([k,l]) => `<option value="${k}" ${a?.type===k?"selected":""}>${l}</option>`).join("")}</select>
    </div>
    <div class="form-row"><label>Titre / Nom</label><input id="arc_titre" value="${escapeHtml(a?.titre||"")}"></div>
    <div class="form-row"><label>Contact (optionnel)</label><input id="arc_contact" value="${escapeHtml(a?.contact||"")}" placeholder="Nom, téléphone, mail..."></div>
    <div class="form-row"><label>Date</label><input type="date" id="arc_date" value="${a?.date||""}"></div>
    <div class="form-row"><label>Notes</label><textarea id="arc_notes" rows="4">${escapeHtml(a?.notes||"")}</textarea></div>
    <button class="btn btn-primary btn-block" id="arc_saveBtn">Enregistrer</button>`);
  $("#arc_saveBtn").onclick = () => {
    const data = {
      id: a?.id || uid(), type: $("#arc_type").value, titre: $("#arc_titre").value.trim(),
      contact: $("#arc_contact").value.trim(), date: $("#arc_date").value, notes: $("#arc_notes").value.trim(),
    };
    if (a) Object.assign(a, data);
    else state.archivesMi.push(data);
    saveArchivesMi(); closeModal(); renderArchives();
    logJournal("archive_ajoutee", `${a ? "Modifié" : "Ajouté"} dans la base de données : ${data.titre || "(sans titre)"}`);
  };
}
$("#archiveAddBtn")?.addEventListener("click", () => openArchiveForm());
$("#archiveSearch")?.addEventListener("input", renderArchives);
// Impression / mise en forme d'un rapport listant toute la base de données.
function printArchivesReport() {
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF();
  const ML = 16, PW = 210;
  try { doc.addImage(SONED_LOGO, "PNG", ML, 12, 18, 18); } catch {}
  doc.setFontSize(15); doc.setFont(undefined, "bold"); doc.text("SONED-Afrique — Base de données", ML + 22, 20);
  doc.setFont(undefined, "normal"); doc.setFontSize(9); doc.text("Rapport généré le " + todayFr(), ML + 22, 26);
  doc.setDrawColor(11,61,28); doc.line(ML, 34, PW - ML, 34);
  let y = 44;
  state.archivesMi.forEach(a => {
    if (y > 270) { doc.addPage(); y = 20; }
    doc.setFont(undefined, "bold"); doc.setFontSize(11);
    doc.text(`[${ARCHIVE_TYPES[a.type] || "Autre"}] ${a.titre || "(sans titre)"}`, ML, y); y += 6;
    doc.setFont(undefined, "normal"); doc.setFontSize(9.5);
    if (a.contact || a.date) { doc.text(`${a.contact || ""}${a.contact && a.date ? " · " : ""}${a.date ? fmtDate(a.date) : ""}`, ML, y); y += 5.5; }
    if (a.notes) { const lines = doc.splitTextToSize(a.notes, PW - 2*ML); doc.text(lines, ML, y); y += lines.length * 5 + 3; }
    y += 4;
  });
  if (!state.archivesMi.length) doc.text("Aucun dossier archivé pour l'instant.", ML, y);
  doc.save(`Base-de-donnees-Suivi-MI-${todayISO()}.pdf`);
}
$("#archivePrintBtn")?.addEventListener("click", printArchivesReport);
renderArchives();

/* ============================================================
   RAPPORT RÉUNIONS — mise en forme et impression (demande du contrat de stage :
   "mise en forme et impression des rapports")
   ============================================================ */
// Rapport mis en forme et imprimable pour un département : un dossier par bloc
// (titre, coordonnateur, partenaire, pays, statut) avec son journal de réunions.
function printReunionReport(dept) {
  const { jsPDF } = window.jspdf;
  const doc = new jsPDF();
  const ML = 16, PW = 210;
  try { doc.addImage(SONED_LOGO, "PNG", ML, 12, 18, 18); } catch {}
  const deptLabel = (DEPARTMENTS[dept] || {}).label || dept;
  doc.setFontSize(15); doc.setFont(undefined, "bold");
  doc.text(`SONED-Afrique — Rapport de suivi MI (${dept} — ${deptLabel})`, ML + 22, 18);
  doc.setFont(undefined, "normal"); doc.setFontSize(9); doc.text("Généré le " + todayFr(), ML + 22, 24);
  doc.setDrawColor(11,61,28); doc.line(ML, 32, PW - ML, 32);
  let y = 42;
  const groups = reunionGroupsByDossier(state.reunions.filter(r => (r.departement || "DHA") === dept));
  if (!groups.length) doc.text("Aucun dossier pour ce département.", ML, y);
  groups.forEach(rows => {
    const last = rows[rows.length - 1];
    if (y > 265) { doc.addPage(); y = 20; }
    doc.setFont(undefined, "bold"); doc.setFontSize(11.5);
    doc.text(reunionDossierLabel(last), ML, y); y += 6;
    doc.setFont(undefined, "normal"); doc.setFontSize(9.5);
    const meta = [lastNonEmpty(rows,"coordonnateur"), lastNonEmpty(rows,"partenaire"), lastNonEmpty(rows,"pays")].filter(Boolean).join(" · ");
    if (meta) { doc.text(meta, ML, y); y += 5.5; }
    const resultat = rows.find(r => r.resultat)?.resultat;
    doc.text(`Statut : ${resultat ? RESULTAT_LABELS[resultat] : "En cours"}`, ML, y); y += 5.5;
    rows.forEach(r => {
      if (!r.notes) return;
      if (y > 275) { doc.addPage(); y = 20; }
      const lines = doc.splitTextToSize(`• ${r.notes}`, PW - 2*ML - 4);
      doc.text(lines, ML + 4, y); y += lines.length * 5 + 2;
    });
    y += 5;
  });
  doc.save(`Rapport-Reunions-${dept}-${todayISO()}.pdf`);
}
$("#reunionReportBtn")?.addEventListener("click", () => printReunionReport(reunionDeptFilter));

/* ============================================================
   FINALISATION DU DÉPÔT & TRADUCTION D'UN DOSSIER
   ============================================================ */
// Finalise et marque un dossier comme déposé — regroupe en un clic ce qui, dans
// le vrai processus, se fait normalement en plusieurs étapes.
function finalizeManifDepot(m) {
  m.statut = "deposee";
  if (!m.dateDepot) m.dateDepot = todayISO();
  m.updatedAt = Date.now();
  saveManifs();
  logJournal("statut_change", `Dépôt finalisé : ${m.titre || "(sans titre)"} → Déposée`);
  toast("Dossier finalisé et marqué comme déposé.");
}
// Traduction : les intitulés et libellés fixes sont traduits par un petit
// dictionnaire intégré (rapide, fonctionne hors-ligne). Pour traduire le texte
// libre (notes, observations) mot à mot, pas de moteur de traduction embarqué
// dans une application statique — on propose alors d'ouvrir Claude, comme pour
// le résumé de dictée.
const I18N_LABELS = {
  fr: { titre: "Titre MI (Manifestation d'intérêt)", partenaire: "Partenaire", departement: "Département",
    dateReunion: "Date de réunion", dateDepot: "Date de dépôt", statut: "Statut", notes: "Notes",
    demandeProposition: "Demande de proposition", rapport: "Rapport" },
  en: { titre: "EOI title (Expression of Interest)", partenaire: "Partner", departement: "Department",
    dateReunion: "Meeting date", dateDepot: "Submission date", statut: "Status", notes: "Notes",
    demandeProposition: "Request for Proposal (RFP)", rapport: "Report" },
  es: { titre: "Título de la MI (Manifestación de Interés)", partenaire: "Socio", departement: "Departamento",
    dateReunion: "Fecha de la reunión", dateDepot: "Fecha de depósito", statut: "Estado", notes: "Notas",
    demandeProposition: "Solicitud de Propuesta (RFP)", rapport: "Informe" },
};
const STATUT_I18N = {
  en: { a_letude: "Under review", en_cours: "In progress", deja_envoyee: "Already sent", deposee: "Submitted", retenue: "Shortlisted", ecartee: "Rejected" },
  es: { a_letude: "En estudio", en_cours: "En curso", deja_envoyee: "Ya enviada", deposee: "Depositada", retenue: "Seleccionada", ecartee: "Descartada" },
};
function openManifTranslate(m) {
  function block(lang) {
    const L = I18N_LABELS[lang];
    const statutTxt = lang === "fr" ? (STATUTS[m.statut] || STATUTS.en_cours).label : (STATUT_I18N[lang][m.statut] || m.statut || "—");
    return `${L.titre} : ${m.titre || "—"}
${L.partenaire} : ${m.partenaire || "—"}
${L.departement} : ${m.departement || "—"}
${L.dateReunion} : ${fmtDate(m.dateReunion)}
${L.dateDepot} : ${fmtDate(m.dateDepot)}
${L.statut} : ${statutTxt}`;
  }
  openModal(`
    <h3>Traduction du dossier</h3>
    <p class="muted">Les intitulés fixes sont traduits automatiquement (hors-ligne). Pour traduire les notes mot à mot, utilise le bouton ci-dessous — comme pour le résumé de dictée, cela ouvre Claude avec le texte déjà copié.</p>
    <b>English</b>
    <div class="doc-preview">${escapeHtml(block("en"))}</div>
    <b style="margin-top:8px;display:block">Español</b>
    <div class="doc-preview">${escapeHtml(block("es"))}</div>
    <div class="modal-actions">
      <button class="btn btn-outline btn-block" id="tr_notesBtn">Traduire les notes avec Claude (copier + ouvrir)</button>
    </div>`);
  $("#tr_notesBtn").onclick = () => {
    const prompt = `Traduis ce texte en anglais et en espagnol, en gardant un style professionnel (Manifestation d'intérêt = Expression of Interest / Manifestación de Interés) :\n\n${m.notes || ""}`;
    navigator.clipboard.writeText(prompt).catch(()=>{});
    window.open("https://claude.ai/new", "_blank");
  };
}

/* ============================================================
   NOTES
   ============================================================ */
function renderNotes() {
  const list = [...state.notes].sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  $("#noteList").innerHTML = list.length ? list.map(n => `
    <div class="note-card" data-id="${n.id}">
      <b>${escapeHtml(n.titre || "(sans titre)")}</b>
      <div class="note-body">${escapeHtml((n.texte || "").slice(0, 160))}${(n.texte||"").length>160?"…":""}</div>
      <span class="note-date">${fmtDate(toISO(new Date(n.updatedAt || Date.now())))}</span>
    </div>`).join("") : `<p class="muted">Aucune note pour l'instant.</p>`;
  $$("#noteList .note-card").forEach(card => card.addEventListener("click", () => openNoteForm(card.dataset.id)));
}
function openNoteForm(id) {
  const n = id ? state.notes.find(x => x.id === id) : {};
  openModal(`
    <h3>${id ? "Modifier" : "Nouvelle"} note</h3>
    <div class="form-row"><label>Titre</label><input id="n_titre" value="${escapeHtml(n.titre || "")}"></div>
    <div class="form-row"><label>Texte</label><div class="cell-wrap"><textarea id="n_texte" rows="6">${escapeHtml(n.texte || "")}</textarea><button type="button" class="dictee-btn" id="n_dicteeBtn" title="Dictée vocale">🎙️</button></div></div>
    <div class="modal-actions">
      <button class="btn btn-primary btn-block" id="n_saveBtn">Enregistrer</button>
      ${id ? `<button class="btn btn-outline" id="n_delBtn">Supprimer</button>` : ""}
    </div>`);
  $("#n_dicteeBtn").addEventListener("click", () => toggleDictation($("#n_dicteeBtn"), $("#n_texte")));
  $("#n_saveBtn").onclick = () => {
    const data = { id: n.id || uid(), titre: $("#n_titre").value.trim(), texte: $("#n_texte").value.trim(), updatedAt: Date.now() };
    const idx = state.notes.findIndex(x => x.id === data.id);
    if (idx >= 0) state.notes[idx] = data; else state.notes.push(data);
    saveNotes(); closeModal(); renderNotes();
    toast("Note enregistrée.");
  };
  if (id) $("#n_delBtn").onclick = () => {
    state.notes = state.notes.filter(x => x.id !== id);
    saveNotes(); closeModal(); renderNotes();
  };
}
$("#noteAddBtn").addEventListener("click", () => openNoteForm());

/* ============================================================
   BILAN
   ============================================================ */
function renderBilan() {
  const total = state.manifs.length;
  const retenues = state.manifs.filter(m => m.statut === "retenue" || m.statut === "deposee").length;
  const ecartees = state.manifs.filter(m => m.statut === "ecartee").length;
  $("#kpiRow2").innerHTML = `
    <div class="kpi"><b>${total}</b><span>Offres traitées</span></div>
    <div class="kpi"><b>${retenues}</b><span>Retenues</span></div>
    <div class="kpi"><b>${ecartees}</b><span>Écartées</span></div>`;
}
const JOURNAL_ICONS = {
  dossier_cree: "🆕", dossier_modifie: "✏️", dossier_supprime: "🗑️", statut_change: "🔀",
  reunion_ajoutee: "🗓️", reunion_confirmee: "✅", decision: "📝", document_genere: "📄",
  decharge_generee: "🖊️", envoi_tableau: "✉️", mail_ami_jour: "✉️", mail_imprevu: "✨", import_reunions: "📥", import_manifs: "📥", nouveau_tableau: "🆕",
  dossier_telecharge: "⬇️", archive_ajoutee: "🗄️",
};
function renderJournal() {
  const list = [...state.journal].sort((a, b) => b.at - a.at).slice(0, 25);
  $("#journalList").innerHTML = list.length ? list.map(j => `
    <div class="item-row">
      <span class="item-emoji">${JOURNAL_ICONS[j.action] || "•"}</span>
      <div class="item-main"><b>${escapeHtml(j.detail || j.action)}</b>
        <span>${new Date(j.at).toLocaleString("fr-FR", { day:"2-digit", month:"short", hour:"2-digit", minute:"2-digit" })}</span>
      </div>
    </div>`).join("") : `<p class="muted">Rien à afficher pour l'instant — chaque action importante viendra s'inscrire ici.</p>`;
}
$("#bilanExportBtn").addEventListener("click", () => {
  const rows = state.manifs.map(m => ({
    Titre: m.titre, Partenaire: m.partenaire, Département: m.departement,
    Statut: (STATUTS[m.statut] || {}).label || m.statut, "Date de dépôt": fmtDate(m.dateDepot),
  }));
  const header = Object.keys(rows[0] || { Titre: "", Partenaire: "", Département: "", Statut: "", "Date de dépôt": "" });
  const csv = [header.join(","), ...rows.map(r => header.map(h => `"${String(r[h] ?? "").replace(/"/g,'""')}"`).join(","))].join("\n");
  const blob = new Blob(["\uFEFF" + csv], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = "Suivi-MI-Bilan.csv"; a.click();
});

/* ============================================================
   RÉGLAGES
   ============================================================ */
function renderSettings() {
  $("#alertsToggle").checked = !!state.settings.alertsOn;
  $("#alertDays").value = state.settings.alertDays || 5;
}
$("#alertsToggle").addEventListener("change", async e => {
  if (e.target.checked && "Notification" in window) {
    const perm = await Notification.requestPermission();
    if (perm !== "granted") { e.target.checked = false; toast("Autorisation refusée — les alertes resteront visibles sur l'accueil."); }
  }
  state.settings.alertsOn = e.target.checked; saveSettings();
});
$("#alertDays").addEventListener("change", e => {
  state.settings.alertDays = Math.max(1, +e.target.value || 5); saveSettings(); renderAll();
});
$("#sigDefaultSetBtn").addEventListener("click", () => $("#sigDefaultFile").click());
$("#sigDefaultFile").addEventListener("change", e => {
  const file = e.target.files[0]; if (!file) return;
  const reader = new FileReader();
  reader.onload = ev => {
    state.settings.signatureDefault = ev.target.result;
    saveSettings();
    toast("Signature par défaut enregistrée — elle sera proposée automatiquement.");
  };
  reader.readAsDataURL(file);
  e.target.value = "";
});
$("#sigDefaultClearBtn").addEventListener("click", () => {
  state.settings.signatureDefault = ""; saveSettings(); toast("Signature par défaut retirée.");
});
$("#changePhraseBtn").addEventListener("click", () => {
  openModal(`
    <h3>Nouvelle phrase d'accès</h3>
    <div class="form-row"><textarea id="np_phrase" rows="2" placeholder="Nouvelle phrase..."></textarea></div>
    <button class="btn btn-primary btn-block" id="np_saveBtn">Enregistrer</button>`);
  $("#np_saveBtn").onclick = async () => {
    const v = $("#np_phrase").value.trim();
    if (v.length < 4) { toast("Phrase trop courte."); return; }
    localStorage.setItem("ami_authHash", await sha256(v));
    closeModal(); toast("Phrase d'accès mise à jour.");
  };
});
/* -------- Équipe par département (chef + employés) -------- */
function openTeamManager(dept) {
  dept = dept && DEPARTMENTS[dept] ? dept : "DHA";
  const t = state.team[dept] || { chef: { nom: "", email: "" }, employes: [] };
  const employesText = (t.employes || []).map(e => `${e.nom || ""} <${e.email || ""}>`).join("\n");
  openModal(`
    <h3>Équipe — ${DEPARTMENTS[dept].label}</h3>
    <div class="dept-tabs" id="teamDeptTabs">${Object.entries(DEPARTMENTS).map(([k,d]) => `
      <button class="dept-tab${k===dept?" active":""}" data-dept="${k}" style="background:${d.color}">${d.label}</button>`).join("")}</div>
    <div class="form-row"><label>Chef de département</label><input id="team_chefNom" placeholder="Nom" value="${escapeHtml(t.chef?.nom || "")}"></div>
    <div class="form-row"><label>Email du chef</label><input id="team_chefEmail" placeholder="chef@soned.sn" value="${escapeHtml(t.chef?.email || "")}"></div>
    <div class="form-row"><label>Employés (un par ligne : Nom &lt;email&gt;)</label><textarea id="team_employes" rows="5" placeholder="Awa Diop <awa@soned.sn>">${escapeHtml(employesText)}</textarea></div>
    <button class="btn btn-primary btn-block" id="team_saveBtn">Enregistrer</button>`);
  $$("#teamDeptTabs .dept-tab").forEach(btn => btn.addEventListener("click", () => openTeamManager(btn.dataset.dept)));
  $("#team_saveBtn").onclick = () => {
    const employes = $("#team_employes").value.split("\n").map(line => {
      const m = line.match(/^(.*?)<(.+?)>\s*$/);
      return m ? { nom: m[1].trim(), email: m[2].trim() } : (line.trim() ? { nom: line.trim(), email: "" } : null);
    }).filter(Boolean);
    state.team[dept] = { chef: { nom: $("#team_chefNom").value.trim(), email: $("#team_chefEmail").value.trim() }, employes };
    saveTeam(); closeModal();
    toast(`Équipe ${DEPARTMENTS[dept].label} enregistrée.`);
  };
}
$("#teamManageBtn").addEventListener("click", () => openTeamManager(reunionDeptFilter));
$("#cheffeManageBtn").addEventListener("click", () => {
  openModal(`
    <h3>Ma responsable</h3>
    <p class="muted">Mise en copie automatiquement sur les mails envoyés à un département, pour garder une trace.</p>
    <div class="form-row"><label>Nom</label><input id="cheffe_nom" value="${escapeHtml(state.settings.cheffeNom || "")}"></div>
    <div class="form-row"><label>Email</label><input id="cheffe_email" value="${escapeHtml(state.settings.cheffeEmail || "")}"></div>
    <button class="btn btn-primary btn-block" id="cheffe_saveBtn">Enregistrer</button>`);
  $("#cheffe_saveBtn").onclick = () => {
    state.settings.cheffeNom = $("#cheffe_nom").value.trim();
    state.settings.cheffeEmail = $("#cheffe_email").value.trim();
    saveSettings(); closeModal(); toast("Enregistré.");
  };
});
$("#monEmailManageBtn").addEventListener("click", () => {
  openModal(`
    <h3>Mon adresse mail</h3>
    <p class="muted">Pour éviter de te tromper entre tes différentes adresses, choisis ici celle qui doit apparaître sur les documents et en signature des mails générés.</p>
    <div class="form-row"><label>Adresse mail à utiliser</label><input id="monemail_input" placeholder="mamadou.fall@..." value="${escapeHtml(state.settings.monEmail || "")}"></div>
    <button class="btn btn-primary btn-block" id="monemail_saveBtn">Enregistrer</button>`);
  $("#monemail_saveBtn").onclick = () => {
    state.settings.monEmail = $("#monemail_input").value.trim();
    saveSettings(); closeModal(); toast("Enregistré.");
  };
});
// Destinataires d'un mail adressé à un département : le chef + ses employés en TO,
// et en copie ma responsable (pour garder une trace) + les chefs des 3 autres
// départements (pour ne pas perdre le message si je me suis trompé de département).
function departmentMailRecipients(dept) {
  dept = (dept || "").toUpperCase().trim();
  const team = DEPARTMENTS[dept] ? teamFor(dept) : null;
  const to = [team?.chef?.email, ...(team?.employes || []).map(e => e.email)].filter(Boolean);
  const otherChefs = Object.keys(DEPARTMENTS)
    .filter(k => k !== dept)
    .map(k => teamFor(k)?.chef?.email)
    .filter(Boolean);
  const cc = [state.settings.cheffeEmail, ...otherChefs].filter(Boolean);
  return { to: to.join(","), cc: cc.join(",") };
}
$("#devSpaceBtn").addEventListener("click", () => {
  openModal(`
    <h3>Espace développeur</h3>
    <p class="muted">Identifiant de cet appareil (pour vérifier que c'est bien le tien) :</p>
    <p class="doc-preview">${escapeHtml(localStorage.getItem("ami_deviceToken"))}</p>
    <p class="muted">Cet identifiant est propre à ce navigateur. Il ne change pas tant que tu ne vides pas les données du site.</p>
    <button class="btn btn-outline btn-block" id="devResetBtn">Réinitialiser toutes les données de l'application</button>`);
  $("#devResetBtn").onclick = () => {
    if (confirm("Supprimer définitivement toutes les données (manifestations, réunions, réglages) ?")) {
      localStorage.clear(); location.reload();
    }
  };
});
$("#backupExportBtn").addEventListener("click", () => {
  const data = {
    manifs: state.manifs, reunions: state.reunions, journal: state.journal,
    notes: state.notes, customLinks: state.customLinks, settings: state.settings,
    exportedAt: new Date().toISOString(),
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = "Suivi-MI-sauvegarde.json"; a.click();
  toast("Fichier exporté — transfère-le maintenant vers l'autre appareil.");
});
$("#backupImportBtn").addEventListener("click", () => $("#backupImportFile").click());
$("#backupImportFile").addEventListener("change", e => {
  const file = e.target.files[0]; if (!file) return;
  if (!confirm("Importer ce fichier va remplacer toutes les données de cet appareil par celles du fichier. Continuer ?")) { e.target.value = ""; return; }
  const reader = new FileReader();
  reader.onload = ev => {
    try {
      const data = JSON.parse(ev.target.result);
      state.manifs = data.manifs || []; state.reunions = data.reunions || [];
      state.journal = data.journal || []; state.notes = data.notes || [];
      state.customLinks = data.customLinks || [];
      state.settings = { ...state.settings, ...(data.settings || {}) };
      saveManifs(); saveReunions(); saveJournal(); saveNotes(); saveCustomLinks(); saveSettings();
      applyTheme(); renderAll();
      toast("Données synchronisées sur cet appareil.");
    } catch { toast("Fichier invalide."); }
  };
  reader.readAsText(file);
  e.target.value = "";
});

/* ============================================================
   LOGO (depuis logo.js)
   ============================================================ */
function applyLogos() {
  $$("img.lock-logo, img.brand-logo, img.credit-logo").forEach(img => { if (typeof LOGO !== "undefined") img.src = LOGO; });
  $$("img.credit-photo").forEach(img => { if (typeof DEV_PHOTO !== "undefined") img.src = DEV_PHOTO; });
  if ($("#devBadgeDate")) $("#devBadgeDate").textContent = new Date().toLocaleDateString("fr-FR", { month: "long", year: "numeric" });
}

/* ============================================================
   RENDU GLOBAL + INIT
   ============================================================ */
function greetingText() {
  const h = new Date().getHours();
  return h < 12 ? "Bonjour, Mamadou" : h < 18 ? "Bon après-midi, Mamadou" : "Bonsoir, Mamadou";
}
/* ============================================================
   TÂCHES (générées automatiquement, process de suivi des MI)
   ============================================================ */
function computeTasks() {
  const tasks = [];
  const today = new Date();
  state.manifs.forEach(m => {
    if (m.statut === "ecartee") return;
    const left = daysBetween(m.dateDepot, today);
    if (left !== null && left >= 0 && left <= 1 && m.statut !== "deposee") {
      const team = DEPARTMENTS[m.departement] ? teamFor(m.departement) : null;
      const mailHref = team?.chef?.email
        ? `mailto:${encodeURIComponent(team.chef.email)}?subject=${encodeURIComponent("Dépôt imminent — " + (m.titre||"dossier"))}&body=${encodeURIComponent("Bonjour,\n\nLe dépôt de ce dossier approche (" + fmtDate(m.dateDepot) + "). Merci de me confirmer que tout est prêt pour la vérification et le dépôt.\n\nCordialement,\nMamadou Fall")}`
        : null;
      tasks.push({
        id: "depot24h-" + m.id,
        title: `Dépôt dans ${left === 0 ? "moins de 24h" : "1 jour"} — vérifier le dossier`,
        sub: `${m.titre || "(sans titre)"} · ${m.partenaire || "—"} · dépôt ${fmtDate(m.dateDepot)}`,
        href: mailHref, hrefLabel: mailHref ? "Demander la vérification" : null,
      });
    }
    // Pas de mouvement depuis quelques jours sur un dossier encore ouvert : relancer.
    const sinceUpdate = m.updatedAt ? Math.floor((Date.now() - m.updatedAt) / 86400000) : null;
    if (sinceUpdate !== null && sinceUpdate >= 2 && sinceUpdate <= 7 && ["en_cours", "a_letude", "deja_envoyee"].includes(m.statut)) {
      tasks.push({
        id: "relance-" + m.id,
        title: `Relancer — pas de nouvelle depuis ${sinceUpdate} jours`,
        sub: `${m.titre || "(sans titre)"} · ${m.partenaire || "—"}`,
      });
    }
  });
  state.reunions.forEach(r => {
    const left = daysBetween(r.dateReunion, today);
    if (left !== null && left <= 0 && !r.lu) {
      tasks.push({
        id: "etat-" + r.id,
        title: `Réunion ${r.numero || 1} à cocher comme lue`,
        sub: `${reunionDossierLabel(r)} · ${DEPARTMENTS[r.departement]?.label || r.departement} · ${fmtDate(r.dateReunion)}`,
      });
    }
  });
  return tasks.filter(t => DB.get("tachesDone", {})[t.id] !== todayISO());
}
// Tâches manuelles : préférées par Mamadou — il les ajoute lui-même, l'application
// les lui rappelle (sur l'accueil si leur date est aujourd'hui ou dépassée).
// Les suggestions automatiques (dépôt proche, relance, réunion à marquer) restent
// disponibles en dessous.
function manualTaskDue(t) {
  if (!t.date) return false;
  return daysBetween(t.date, new Date()) <= 0;
}
function renderTaches() {
  const manuelles = state.tachesManuelles.filter(t => !t.done);
  const auto = computeTasks();
  $("#tachesEmptyMsg").style.display = (manuelles.length || auto.length) ? "none" : "block";
  $("#tachesManuellesList").innerHTML = manuelles.map(t => `
    <div class="card" data-task="${t.id}">
      <b>${escapeHtml(t.texte)}</b>
      ${t.date ? `<p class="muted" style="margin:4px 0 8px">${manualTaskDue(t) ? "⏰ À faire — " : "Prévue le "}${fmtDate(t.date)}</p>` : ""}
      <div class="row-btns">
        <button class="btn btn-ghost btn-sm taches-man-done" data-id="${t.id}">Marquer fait</button>
        <button class="btn btn-outline btn-sm taches-man-del" data-id="${t.id}">Supprimer</button>
      </div>
    </div>`).join("");
  $("#tachesAutoList").innerHTML = auto.map(t => `
    <div class="card" data-task="${t.id}">
      <b>${escapeHtml(t.title)}</b>
      <p class="muted" style="margin:4px 0 8px">${escapeHtml(t.sub)}</p>
      <div class="row-btns">
        ${t.href ? `<a class="btn btn-outline btn-sm" href="${t.href}">${escapeHtml(t.hrefLabel)}</a>` : ""}
        <button class="btn btn-ghost btn-sm task-done" data-id="${t.id}">Marquer fait</button>
      </div>
    </div>`).join("");
  $("#tachesAutoHead").style.display = auto.length ? "" : "none";
  $$(".taches-man-done").forEach(btn => btn.addEventListener("click", () => {
    const t = state.tachesManuelles.find(x => x.id === btn.dataset.id);
    if (t) t.done = true;
    saveTachesManuelles(); renderAll();
  }));
  $$(".taches-man-del").forEach(btn => btn.addEventListener("click", () => {
    state.tachesManuelles = state.tachesManuelles.filter(x => x.id !== btn.dataset.id);
    saveTachesManuelles(); renderAll();
  }));
  $$(".task-done").forEach(btn => btn.addEventListener("click", () => {
    const done = DB.get("tachesDone", {});
    done[btn.dataset.id] = todayISO();
    DB.set("tachesDone", done);
    renderTaches();
  }));
}
$("#tacheAddBtn")?.addEventListener("click", () => {
  openModal(`
    <h3>Nouvelle tâche</h3>
    <div class="form-row"><label>Quoi ?</label><input id="tache_texte" placeholder="Ex. Relancer le PNAR"></div>
    <div class="form-row"><label>Date (optionnel)</label><input type="date" id="tache_date"></div>
    <button class="btn btn-primary btn-block" id="tache_saveBtn">Ajouter</button>`);
  $("#tache_saveBtn").onclick = () => {
    const texte = $("#tache_texte").value.trim();
    if (!texte) { toast("Écris au moins quelques mots."); return; }
    state.tachesManuelles.push({ id: uid(), texte, date: $("#tache_date").value || "", done: false });
    saveTachesManuelles(); closeModal(); renderAll();
    toast("Tâche ajoutée.");
  };
});
function renderAll() {
  $("#greeting").textContent = greetingText();
  renderHome();
  renderManifList();
  renderReunionList();
  renderTaches();
  renderNotes();
  renderSearchLinks();
  renderBilan();
  renderJournal();
  renderSettings();
}

applyLogos();
applyTheme();
initAuth();

/* Service worker (installabilité, usage hors-ligne) */
if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => navigator.serviceWorker.register("sw.js").catch(() => {}));
}
