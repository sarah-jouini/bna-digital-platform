console.log("app.js loaded");

/* =========================
   STORAGE KEYS
========================= */
const USERS_KEY = "bank_portal_users";
const CLIENTS_KEY = "bank_portal_clients";
const FACTURES_KEY = "bank_portal_factures";
const CASH_KEY = "bank_portal_cash";

const RESET_KEY = "bank_portal_password_resets"; // forgot-password requests
const AUDIT_KEY = "bank_portal_audit";           // admin audit log

// POC encryption key (in real apps: server-side vault)
const AES_SECRET = "BNA_AES_DEMO_KEY_2026";

/* =========================
   BASIC STORAGE HELPERS
========================= */
function loadJson(key, fallback = []) {
  try { return JSON.parse(localStorage.getItem(key) || JSON.stringify(fallback)); }
  catch { return fallback; }
}
function saveJson(key, value) {
  localStorage.setItem(key, JSON.stringify(value));
}

function loadUsers(){ return loadJson(USERS_KEY, []); }
function saveUsers(users){ saveJson(USERS_KEY, users); }

function loadClients(){ return loadJson(CLIENTS_KEY, []); }
function saveClients(list){ saveJson(CLIENTS_KEY, list); }

function loadFactures(){ return loadJson(FACTURES_KEY, []); }
function saveFactures(list){ saveJson(FACTURES_KEY, list); }

function loadCash(){ return loadJson(CASH_KEY, []); }
function saveCash(list){ saveJson(CASH_KEY, list); }

function loadResets(){ return loadJson(RESET_KEY, []); }
function saveResets(list){ saveJson(RESET_KEY, list); }

function loadAudit(){ return loadJson(AUDIT_KEY, []); }
function saveAudit(list){ saveJson(AUDIT_KEY, list); }

/* =========================
   UTILS
========================= */
function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (m) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#039;"
  }[m]));
}

// ✅ NEW: mask bank account / RIB for director views
function maskAccount(acc) {
  const s = String(acc || "").replace(/\s+/g, "");
  if (s.length <= 6) return "••••••";
  const first = s.slice(0, 4);
  const last = s.slice(-4);
  return `${first}••••••••${last}`;
}

function logout() { window.location.href = "login.html"; }

function scrollToRequests() {
  const section = document.getElementById("requestsSection");
  if (section) section.scrollIntoView({ behavior: "smooth", block: "start" });
}

function isTodayISO(iso) {
  if (!iso) return false;
  const d = new Date(iso);
  const now = new Date();
  return d.getFullYear() === now.getFullYear() &&
         d.getMonth() === now.getMonth() &&
         d.getDate() === now.getDate();
}

/* =========================
   CRYPTO HELPERS (AES + SHA-256)
   Requires CryptoJS loaded on pages that use it.
========================= */
function hashCIN(cin) {
  if (typeof CryptoJS === "undefined") return "";
  return CryptoJS.SHA256(String(cin).trim()).toString();
}

function encryptObj(obj) {
  if (typeof CryptoJS === "undefined") throw new Error("CryptoJS not loaded");
  return CryptoJS.AES.encrypt(JSON.stringify(obj), AES_SECRET).toString();
}

function decryptObj(cipherText) {
  if (typeof CryptoJS === "undefined") throw new Error("CryptoJS not loaded");
  const bytes = CryptoJS.AES.decrypt(cipherText, AES_SECRET);
  const plain = bytes.toString(CryptoJS.enc.Utf8);
  return JSON.parse(plain);
}

/* =========================
   PASSWORD HASHING (SHA-256 + SALT) - POC
========================= */
function makeSalt() {
  return (crypto.randomUUID ? crypto.randomUUID() : String(Date.now())) + Math.random().toString(16).slice(2);
}

function hashPassword(password, salt) {
  if (typeof CryptoJS === "undefined") throw new Error("CryptoJS not loaded");
  return CryptoJS.SHA256(String(password) + "::" + String(salt)).toString();
}

// ✅ migrate old users that still have plain "password"
(function migratePlainPasswords(){
  if (typeof CryptoJS === "undefined") return;

  const users = loadUsers();
  let changed = false;

  for (const u of users) {
    if (u.password && !u.passwordHash) {
      const salt = makeSalt();
      u.salt = salt;
      u.passwordHash = hashPassword(u.password, salt);
      delete u.password;
      changed = true;
    }
  }

  if (changed) saveUsers(users);
})();

/* =========================
   AUDIT
========================= */
function addAudit(action, details) {
  const list = loadAudit();
  list.unshift({
    id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
    action,
    details,
    at: new Date().toISOString()
  });
  saveAudit(list.slice(0, 300));
}

/* =========================
   REGISTER (PENDING)
========================= */
(function registerHandler(){
  const form = document.getElementById("registerForm");
  if (!form) return;

  form.addEventListener("submit", (e) => {
    e.preventDefault();

    const fullName = document.getElementById("fullName").value.trim();
    const username = document.getElementById("username").value.trim();
    const password = document.getElementById("password").value;
    const role = document.getElementById("role").value;

    const users = loadUsers();

    if (users.some(u => u.username.toLowerCase() === username.toLowerCase())) {
      alert("Username already exists.");
      return;
    }

    const salt = makeSalt();
    const passwordHash = hashPassword(password, salt);

    users.push({
      id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
      fullName,
      username,
      role,
      status: "PENDING",
      createdAt: new Date().toISOString(),

      // ✅ hashed password (POC)
      salt,
      passwordHash
    });

    saveUsers(users);
    alert("✅ Request sent! Waiting for admin approval.");
    window.location.href = "login.html";
  });
})();

/* =========================
   LOGIN (APPROVED only)
========================= */
(function loginHandler(){
  const form = document.getElementById("loginForm");
  if (!form) return;

  form.addEventListener("submit", (e) => {
    e.preventDefault();

    const username = document.getElementById("loginUsername").value.trim();
    const password = document.getElementById("loginPassword").value;
    const msg = document.getElementById("loginMsg");

    const users = loadUsers();
    const user = users.find(u => u.username.toLowerCase() === username.toLowerCase());

    if (msg) msg.style.display = "block";

    if (!user) {
      if (msg) { msg.textContent = "Access denied: user not registered."; msg.className = "msg msg-error"; }
      return;
    }

    let okPassword = false;

    try {
      if (user.passwordHash && user.salt) {
        const inputHash = hashPassword(password, user.salt);
        okPassword = (inputHash === user.passwordHash);
      } else if (user.password) {
        okPassword = (user.password === password);
      }
    } catch {
      okPassword = (user.password && user.password === password);
    }

    if (!okPassword) {
      if (msg) { msg.textContent = "Access denied: incorrect password."; msg.className = "msg msg-error"; }
      return;
    }

    if (user.status !== "APPROVED") {
      if (msg) { msg.textContent = "Your account is pending admin approval."; msg.className = "msg msg-warn"; }
      return;
    }

    if (msg) { msg.textContent = "Login successful. Redirecting..."; msg.className = "msg msg-ok"; }

    setTimeout(() => {
      if (user.role === "ADMIN") window.location.href = "admin-dashboard.html";
      else if (user.role === "DIRECTOR") window.location.href = "director-dashboard.html";
      else window.location.href = "agent-client.html";
    }, 250);
  });
})();

/* =========================
   FORGOT PASSWORD (send request to admin)
   Called from login.html onclick="requestPasswordReset()"
========================= */
function requestPasswordReset() {
  const username = document.getElementById("loginUsername")?.value.trim();
  const msg = document.getElementById("loginMsg");

  if (!username) {
    if (msg) { msg.style.display="block"; msg.textContent="Enter your username first."; msg.className="msg msg-warn"; }
    return;
  }

  const users = loadUsers();
  const user = users.find(u => u.username.toLowerCase() === username.toLowerCase());

  if (!user) {
    if (msg) { msg.style.display="block"; msg.textContent="User not found."; msg.className="msg msg-error"; }
    return;
  }

  const resets = loadResets();
  if (resets.some(r => r.username.toLowerCase() === user.username.toLowerCase() && r.status === "PENDING")) {
    if (msg) { msg.style.display="block"; msg.textContent="Reset request already sent. Please wait for admin."; msg.className="msg msg-warn"; }
    return;
  }

  resets.push({
    id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
    username: user.username,
    role: user.role,
    status: "PENDING",
    requestedAt: new Date().toISOString()
  });

  saveResets(resets);

  if (msg) { msg.style.display="block"; msg.textContent="✅ Password reset request sent to admin."; msg.className="msg msg-ok"; }
}

/* =========================
   ADMIN: REQUESTS (approve/reject)
========================= */
(function adminRequestsPage(){
  const requestsList = document.getElementById("requestsList");
  if (!requestsList) return;
  renderRequestsForAdmin();

  function renderRequestsForAdmin() {
    const users = loadUsers();
    const pending = users.filter(u => u.status === "PENDING");

    const pendingCount = document.getElementById("pendingCount");
    if (pendingCount) pendingCount.textContent = `${pending.length} pending`;

    const pendingStat = document.getElementById("pendingStat");
    if (pendingStat) pendingStat.textContent = String(pending.length);

    const usersStat = document.getElementById("usersStat");
    if (usersStat) usersStat.textContent = String(users.length);

    const notifBadge = document.getElementById("notifBadge");
    const resetPending = loadResets().filter(r => r.status === "PENDING").length;
    const totalNotif = pending.length + resetPending;

    if (notifBadge) {
      notifBadge.style.display = totalNotif > 0 ? "grid" : "none";
      notifBadge.textContent = String(totalNotif);
    }

    if (pending.length === 0) {
      requestsList.innerHTML = `<p class="muted">No pending account requests.</p>`;
      return;
    }

    requestsList.innerHTML = pending.map(u => `
      <div class="request-row">
        <div>
          <strong>${escapeHtml(u.fullName)}</strong>
          <div class="muted">@${escapeHtml(u.username)} • role: ${escapeHtml(u.role)}</div>
        </div>
        <div class="row-actions">
          <button class="btn small ok" onclick="approveUser('${u.id}')">Approve</button>
          <button class="btn small danger" onclick="rejectUser('${u.id}')">Reject</button>
        </div>
      </div>
    `).join("");
  }

  window.renderRequestsForAdmin = renderRequestsForAdmin;
})();

function approveUser(userId) {
  const users = loadUsers();
  const u = users.find(x => x.id === userId);
  if (!u) return;

  u.status = "APPROVED";
  saveUsers(users);

  addAudit("APPROVE_ACCOUNT", `Approved @${u.username} (${u.role})`);
  if (typeof window.renderRequestsForAdmin === "function") window.renderRequestsForAdmin();
}

function rejectUser(userId) {
  const users = loadUsers();
  const u = users.find(x => x.id === userId);
  saveUsers(users.filter(x => x.id !== userId));

  if (u) addAudit("REJECT_ACCOUNT", `Rejected @${u.username} (${u.role})`);
  if (typeof window.renderRequestsForAdmin === "function") window.renderRequestsForAdmin();
}

/* =========================
   ADMIN DASHBOARD KPIs + Recent actions
========================= */
(function renderAdminDashboard(){
  const kpiPending = document.getElementById("kpiPending");
  const kpiUsers = document.getElementById("kpiUsers");
  const kpiApprovedToday = document.getElementById("kpiApprovedToday");
  const actionsBox = document.getElementById("adminActionsList");
  const notifBadge = document.getElementById("notifBadge");

  if (!kpiPending && !actionsBox && !notifBadge) return;

  const users = loadUsers();
  const pending = users.filter(u => u.status === "PENDING").length;
  const resetPending = loadResets().filter(r => r.status === "PENDING").length;
  const totalNotif = pending + resetPending;

  if (kpiPending) kpiPending.textContent = String(pending);
  if (kpiUsers) kpiUsers.textContent = String(users.length);

  const approvedToday = loadAudit().filter(x => x.action === "APPROVE_ACCOUNT" && isTodayISO(x.at)).length;
  if (kpiApprovedToday) kpiApprovedToday.textContent = String(approvedToday);

  if (notifBadge) {
    notifBadge.style.display = totalNotif > 0 ? "grid" : "none";
    notifBadge.textContent = String(totalNotif);
  }

  if (actionsBox) {
    const last = loadAudit().slice(0, 5);
    actionsBox.innerHTML = last.length
      ? last.map(ev => `
          <div class="request-row">
            <div>
              <strong>${escapeHtml(ev.action)}</strong>
              <div class="muted">${escapeHtml(ev.details)}</div>
              <div class="muted">Date: ${escapeHtml(new Date(ev.at).toLocaleString())}</div>
            </div>
            <span class="badge">AUDIT</span>
          </div>
        `).join("")
      : `<p class="muted">No actions yet.</p>`;
  }
})();

/* =========================
   ADMIN PASSWORD PAGE: show reset requests + reset password
========================= */
(function renderResetRequests(){
  const box = document.getElementById("resetRequests");
  if (!box) return;

  const pending = loadResets().filter(r => r.status === "PENDING");
  if (!pending.length) {
    box.innerHTML = `<p class="muted">No password reset requests.</p>`;
    return;
  }

  box.innerHTML = pending.map(r => `
    <div class="request-row">
      <div>
        <strong>@${escapeHtml(r.username)}</strong>
        <div class="muted">Role: ${escapeHtml(r.role)}</div>
        <div class="muted">Requested: ${escapeHtml(new Date(r.requestedAt).toLocaleString())}</div>
      </div>
      <div class="row-actions">
        <button class="btn small ok" onclick="markResetDone('${r.id}')">Mark Done</button>
        <button class="btn small danger" onclick="rejectReset('${r.id}')">Reject</button>
      </div>
    </div>
  `).join("");
})();

function markResetDone(id){
  const resets = loadResets();
  const r = resets.find(x => x.id === id);
  if (!r) return;
  r.status = "DONE";
  saveResets(resets);
  addAudit("RESET_REQUEST_DONE", `Reset request processed for @${r.username}`);
  location.reload();
}

function rejectReset(id){
  const resets = loadResets().filter(x => x.id !== id);
  saveResets(resets);
  addAudit("RESET_REQUEST_REJECT", `Reset request rejected (id=${id})`);
  location.reload();
}

// Actual password reset by admin (hashed)
function resetUserPassword(){
  const username = document.getElementById("pwUsername")?.value.trim();
  const pwNew = document.getElementById("pwNew")?.value;
  const pwConfirm = document.getElementById("pwConfirm")?.value;
  const msg = document.getElementById("pwMsg");
  const box = document.getElementById("pwUserBox");

  if (msg) { msg.style.display="block"; msg.className="msg msg-warn"; }
  if (box) box.style.display="none";

  if (!username || !pwNew || !pwConfirm) {
    if (msg) { msg.textContent="Fill all fields."; msg.className="msg msg-error"; }
    return;
  }
  if (pwNew !== pwConfirm) {
    if (msg) { msg.textContent="Passwords do not match."; msg.className="msg msg-error"; }
    return;
  }

  const users = loadUsers();
  const u = users.find(x => x.username.toLowerCase() === username.toLowerCase());
  if (!u) {
    if (msg) { msg.textContent="User not found."; msg.className="msg msg-error"; }
    return;
  }

  const newSalt = makeSalt();
  u.salt = newSalt;
  u.passwordHash = hashPassword(pwNew, newSalt);
  delete u.password;

  saveUsers(users);

  addAudit("RESET_PASSWORD", `Password reset for @${u.username} (${u.role})`);

  if (msg) { msg.textContent="✅ Password reset successfully."; msg.className="msg msg-ok"; }

  if (box) {
    box.style.display="block";
    box.innerHTML = `
      <h3 style="margin:0 0 8px;">User info</h3>
      <div class="muted">@${escapeHtml(u.username)} • role: ${escapeHtml(u.role)} • status: ${escapeHtml(u.status)}</div>
    `;
  }
}

/* =========================
   ADMIN AUDIT PAGE
========================= */
(function renderAuditPage(){
  const auditList = document.getElementById("auditList");
  if (!auditList) return;

  const list = loadAudit().slice(0, 10);
  auditList.innerHTML = list.length
    ? list.map(ev => `
        <div class="request-row">
          <div>
            <strong>${escapeHtml(ev.action)}</strong>
            <div class="muted">${escapeHtml(ev.details)}</div>
            <div class="muted">Date: ${escapeHtml(new Date(ev.at).toLocaleString())}</div>
          </div>
          <span class="badge">LOG</span>
        </div>
      `).join("")
    : `<p class="muted">No audit events yet.</p>`;
})();

/* =========================
   AGENT: ADD CLIENT (encrypted)
========================= */
(function agentClientForm(){
  const form = document.getElementById("clientForm");
  if (!form) return;

  form.addEventListener("submit", (e) => {
    e.preventDefault();

    const msg = document.getElementById("clientMsg");
    if (msg) { msg.style.display="block"; msg.className="msg msg-warn"; }

    const payload = {
      name: document.getElementById("c_name").value.trim(),
      familyName: document.getElementById("c_family").value.trim(),
      cin: document.getElementById("c_cin").value.trim(),
      account: document.getElementById("c_account").value.trim(),
      phone: document.getElementById("c_phone").value.trim(),
      balance: document.getElementById("c_balance").value.trim(),
      createdAt: new Date().toISOString()
    };

    if (!payload.cin || !payload.name) {
      if (msg) { msg.textContent="Please fill all fields."; msg.className="msg msg-error"; }
      return;
    }

    const cin_hash = hashCIN(payload.cin);
    const list = loadClients();

    if (list.some(c => c.cin_hash === cin_hash)) {
      if (msg) { msg.textContent="Client already exists (same CIN)."; msg.className="msg msg-error"; }
      return;
    }

    const record = {
      id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
      cin_hash,
      encrypted_data: encryptObj(payload),
      createdAt: payload.createdAt
    };

    list.push(record);
    saveClients(list);

    if (msg) { msg.textContent="✅ Client saved (encrypted)."; msg.className="msg msg-ok"; }
    form.reset();
  });
})();

/* =========================
   AGENT: FACTURE (encrypted)
========================= */
(function agentFactureForm(){
  const form = document.getElementById("factureForm");
  if (!form) return;

  form.addEventListener("submit", (e) => {
    e.preventDefault();

    const msg = document.getElementById("factureMsg");
    if (msg) { msg.style.display="block"; msg.className="msg msg-warn"; }

    const payload = {
      factureNumber: document.getElementById("f_number").value.trim(),
      name: document.getElementById("f_name").value.trim(),
      familyName: document.getElementById("f_family").value.trim(),
      cin: document.getElementById("f_cin").value.trim(),
      createdAt: new Date().toISOString()
    };

    if (!payload.factureNumber || !payload.cin) {
      if (msg) { msg.textContent="Please fill all fields."; msg.className="msg msg-error"; }
      return;
    }

    const record = {
      id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
      cin_hash: hashCIN(payload.cin),
      encrypted_data: encryptObj(payload),
      createdAt: payload.createdAt
    };

    const list = loadFactures();
    list.push(record);
    saveFactures(list);

    if (msg) { msg.textContent="✅ Facture saved (encrypted)."; msg.className="msg msg-ok"; }
    form.reset();
  });
})();

/* =========================
   AGENT: CASH (encrypted)
========================= */
(function agentCashForm(){
  const form = document.getElementById("cashForm");
  if (!form) return;

  form.addEventListener("submit", (e) => {
    e.preventDefault();

    const msg = document.getElementById("cashMsg");
    if (msg) { msg.style.display="block"; msg.className="msg msg-warn"; }

    const payload = {
      name: document.getElementById("m_name").value.trim(),
      familyName: document.getElementById("m_family").value.trim(),
      cin: document.getElementById("m_cin").value.trim(),
      account: document.getElementById("m_account").value.trim(),
      amount: Number(document.getElementById("m_amount").value),
      type: document.getElementById("m_type").value,
      createdAt: new Date().toISOString()
    };

    if (!payload.cin || !payload.account || !payload.amount) {
      if (msg) { msg.textContent="Please fill all fields."; msg.className="msg msg-error"; }
      return;
    }

    const record = {
      id: crypto.randomUUID ? crypto.randomUUID() : String(Date.now()),
      cin_hash: hashCIN(payload.cin),
      encrypted_data: encryptObj(payload),
      createdAt: payload.createdAt
    };

    const list = loadCash();
    list.push(record);
    saveCash(list);

    if (msg) {
      msg.textContent = payload.type === "DEPOSIT"
        ? "✅ Deposit saved (encrypted)."
        : "✅ Withdrawal saved (encrypted).";
      msg.className = "msg msg-ok";
    }

    form.reset();
  });
})();

/* =========================
   DIRECTOR: SEARCH CLIENT by CIN
========================= */
function searchClient(){
  const cin = document.getElementById("searchCIN")?.value.trim();
  const msg = document.getElementById("searchMsg");
  const box = document.getElementById("resultBox");

  if (msg) { msg.style.display="block"; msg.className="msg msg-warn"; }
  if (box) box.style.display="none";

  if (!cin) {
    if (msg) { msg.textContent="Enter a CIN."; msg.className="msg msg-error"; }
    return;
  }

  const cinHash = hashCIN(cin);
  const list = loadClients();
  const found = list.find(x => x.cin_hash === cinHash);

  if (!found) {
    if (msg) { msg.textContent="No client found for this CIN."; msg.className="msg msg-error"; }
    return;
  }

  let data;
  try { data = decryptObj(found.encrypted_data); }
  catch {
    if (msg) { msg.textContent="Decryption error."; msg.className="msg msg-error"; }
    return;
  }

  if (msg) msg.style.display="none";

  if (box) {
    box.style.display="block";
    box.innerHTML = `
      <h3 style="margin:0 0 10px;">Client Information</h3>
      <div class="form-grid" style="margin:0;">
        <div class="field"><b>Name:</b><div class="muted">${escapeHtml(data.name)}</div></div>
        <div class="field"><b>Family:</b><div class="muted">${escapeHtml(data.familyName)}</div></div>
        <div class="field"><b>CIN:</b><div class="muted">${escapeHtml(data.cin)}</div></div>
        <div class="field"><b>Account:</b><div class="muted">${escapeHtml(maskAccount(data.account))}</div></div>
        <div class="field"><b>Phone:</b><div class="muted">${escapeHtml(data.phone)}</div></div>
        <div class="field"><b>Balance:</b><div class="muted">${escapeHtml(data.balance)}</div></div>
      </div>
      <p class="muted" style="margin-top:10px;">Stored: AES encrypted payload + SHA-256(CIN) index.</p>
    `;
  }
}

/* =========================
   DIRECTOR: SEARCH FACTURES by CIN
========================= */
function searchFactures(){
  const cin = document.getElementById("searchFactureCIN")?.value.trim();
  const msg = document.getElementById("factureSearchMsg");
  const out = document.getElementById("factureResults");

  if (msg) { msg.style.display="block"; msg.className="msg msg-warn"; }
  if (out) out.innerHTML = "";

  if (!cin) {
    if (msg) { msg.textContent="Enter a CIN."; msg.className="msg msg-error"; }
    return;
  }

  const cinHash = hashCIN(cin);
  const list = loadFactures().filter(x => x.cin_hash === cinHash);

  if (!list.length) {
    if (msg) { msg.textContent="No facture payments found."; msg.className="msg msg-error"; }
    return;
  }

  if (msg) msg.style.display="none";

  out.innerHTML = list
    .sort((a,b) => new Date(b.createdAt) - new Date(a.createdAt))
    .map(r => {
      let data;
      try { data = decryptObj(r.encrypted_data); } catch { data = null; }
      return `
        <div class="request-row">
          <div>
            <strong>Facture #${escapeHtml(data?.factureNumber ?? "N/A")}</strong>
            <div class="muted">${escapeHtml((data?.name ?? ""))} ${escapeHtml((data?.familyName ?? ""))} • CIN: ${escapeHtml((data?.cin ?? ""))}</div>
            <div class="muted">Date: ${escapeHtml(new Date(r.createdAt).toLocaleString())}</div>
          </div>
          <span class="badge">FACTURE</span>
        </div>
      `;
    }).join("");
}

/* =========================
   DIRECTOR: SEARCH CASH by CIN
========================= */
function searchCash(){
  const cin = document.getElementById("searchCashCIN")?.value.trim();
  const msg = document.getElementById("cashSearchMsg");
  const out = document.getElementById("cashResults");

  if (msg) { msg.style.display="block"; msg.className="msg msg-warn"; }
  if (out) out.innerHTML = "";

  if (!cin) {
    if (msg) { msg.textContent="Enter a CIN."; msg.className="msg msg-error"; }
    return;
  }

  const cinHash = hashCIN(cin);
  const list = loadCash().filter(x => x.cin_hash === cinHash);

  if (!list.length) {
    if (msg) { msg.textContent="No cash operations found."; msg.className="msg msg-error"; }
    return;
  }

  if (msg) msg.style.display="none";

  out.innerHTML = list
    .sort((a,b) => new Date(b.createdAt) - new Date(a.createdAt))
    .map(r => {
      let data;
      try { data = decryptObj(r.encrypted_data); } catch { data = null; }
      const label = data?.type === "DEPOSIT" ? "Deposit" : "Withdraw";
      return `
        <div class="request-row">
          <div>
            <strong>${escapeHtml(label)} • ${escapeHtml(String(data?.amount ?? ""))} TND</strong>
            <div class="muted">${escapeHtml((data?.name ?? ""))} ${escapeHtml((data?.familyName ?? ""))} • CIN: ${escapeHtml((data?.cin ?? ""))}</div>
            <div class="muted">Account: ${escapeHtml(maskAccount(data?.account ?? ""))} • Date: ${escapeHtml(new Date(r.createdAt).toLocaleString())}</div>
          </div>
          <span class="badge">CASH</span>
        </div>
      `;
    }).join("");
}

/* =========================
   DIRECTOR MAIN DASHBOARD KPIs + last 5 ops
========================= */
(function renderDirectorDashboard(){
  const kpiOpsToday = document.getElementById("kpiOpsToday");
  const kpiDeposits = document.getElementById("kpiDeposits");
  const kpiWithdraws = document.getElementById("kpiWithdraws");
  const kpiClients = document.getElementById("kpiClients");
  const kpiFactures = document.getElementById("kpiFactures");
  const kpiCashOps = document.getElementById("kpiCashOps");
  const lastOpsList = document.getElementById("lastOpsList");

  if (!kpiOpsToday && !lastOpsList) return;

  const clients = loadClients();
  const factures = loadFactures();
  const cashOps = loadCash();

  const opsToday = factures.filter(r => isTodayISO(r.createdAt)).length +
                   cashOps.filter(r => isTodayISO(r.createdAt)).length;

  let depositsSum = 0;
  let withdrawSum = 0;

  for (const r of cashOps) {
    try {
      const d = decryptObj(r.encrypted_data);
      const amt = Number(d.amount) || 0;
      if (d.type === "DEPOSIT") depositsSum += amt;
      if (d.type === "WITHDRAW") withdrawSum += amt;
    } catch {}
  }

  if (kpiClients) kpiClients.textContent = String(clients.length);
  if (kpiFactures) kpiFactures.textContent = String(factures.length);
  if (kpiCashOps) kpiCashOps.textContent = String(cashOps.length);
  if (kpiOpsToday) kpiOpsToday.textContent = String(opsToday);
  if (kpiDeposits) kpiDeposits.textContent = String(depositsSum);
  if (kpiWithdraws) kpiWithdraws.textContent = String(withdrawSum);

  if (lastOpsList) {
    const ops = [];

    for (const r of factures) {
      let d=null; try { d = decryptObj(r.encrypted_data); } catch {}
      ops.push({
        kind:"FACTURE",
        at:r.createdAt,
        title: d ? `Facture #${d.factureNumber}` : "Facture",
        sub: d ? `${d.name} ${d.familyName} • CIN: ${d.cin}` : "Encrypted"
      });
    }
    for (const r of cashOps) {
      let d=null; try { d = decryptObj(r.encrypted_data); } catch {}
      const label = d?.type === "DEPOSIT" ? "Deposit" : "Withdraw";
      ops.push({
        kind:"CASH",
        at:r.createdAt,
        title: d ? `${label} • ${d.amount} TND` : "Cash operation",
        sub: d ? `${d.name} ${d.familyName} • CIN: ${d.cin}` : "Encrypted"
      });
    }

    ops.sort((a,b) => new Date(b.at) - new Date(a.at));
    const last5 = ops.slice(0,5);

    lastOpsList.innerHTML = last5.length
      ? last5.map(o => `
          <div class="request-row">
            <div>
              <strong>${escapeHtml(o.title)}</strong>
              <div class="muted">${escapeHtml(o.sub)}</div>
              <div class="muted">Date: ${escapeHtml(new Date(o.at).toLocaleString())}</div>
            </div>
            <span class="badge">${escapeHtml(o.kind)}</span>
          </div>
        `).join("")
      : `<p class="muted">No operations yet.</p>`;
  }
})();