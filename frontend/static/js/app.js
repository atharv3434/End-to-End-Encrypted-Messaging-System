/**
 * frontend/static/js/app.js
 * ──────────────────────────
 * Chat UI logic — handles auth, user list, messaging.
 * Calls E2ECrypto for all encryption/decryption.
 */

const API = "/api";
let token       = null;
let myUsername  = null;
let myPrivKey   = null;
let myPubKeyB64 = null;
let activeChat  = null;       // username of current conversation partner
let pubKeyCache = {};         // username → public key b64
let pollTimer   = null;

// ── Bootstrap ─────────────────────────────────────────────────────────────────

document.addEventListener("DOMContentLoaded", async () => {
  token = sessionStorage.getItem("jwt_token");
  myUsername = sessionStorage.getItem("username");

  const keys = await E2ECrypto.loadKeyPairFromSession();
  if (token && myUsername && keys) {
    myPrivKey   = keys.privateKey;
    myPubKeyB64 = keys.publicKeyB64;
    showApp();
    await loadUserList();
  } else {
    showAuth();
  }
});

// ── Views ─────────────────────────────────────────────────────────────────────

function showAuth()  { document.getElementById("auth-view").classList.remove("hidden"); document.getElementById("app-view").classList.add("hidden"); }
function showApp()   { document.getElementById("auth-view").classList.add("hidden");    document.getElementById("app-view").classList.remove("hidden"); document.getElementById("my-name").textContent = myUsername; }

// ── Auth ──────────────────────────────────────────────────────────────────────

async function register() {
  const username = val("reg-user");
  const password = val("reg-pass");
  if (!username || !password) return toast("Fill in all fields", "error");

  try {
    showLoading("Generating your encryption keys…");
    const { publicKeyB64, keyPair } = await E2ECrypto.generateKeyPair();

    const res = await post(`${API}/auth/register`, { username, password, public_key: publicKeyB64 });
    token      = res.access_token;
    myUsername = res.username;
    myPrivKey   = keyPair.privateKey;
    myPubKeyB64 = publicKeyB64;

    sessionStorage.setItem("jwt_token", token);
    sessionStorage.setItem("username",  myUsername);
    await E2ECrypto.saveKeyPairToSession(keyPair);

    toast("Account created! Your keys are generated.", "success");
    showApp();
    await loadUserList();
  } catch (e) {
    toast(e.message, "error");
  } finally {
    hideLoading();
  }
}

async function login() {
  const username = val("login-user");
  const password = val("login-pass");
  if (!username || !password) return toast("Fill in all fields", "error");

  try {
    showLoading("Logging in…");

    // Check for existing keys in session
    let keys = await E2ECrypto.loadKeyPairFromSession();
    if (!keys || sessionStorage.getItem("username") !== username) {
      // No saved keys — user must re-register or import their key
      hideLoading();
      toast("No saved keys found for this session. Please register or refresh.", "error");
      return;
    }

    const res = await post(`${API}/auth/login`, { username, password });
    token       = res.access_token;
    myUsername  = res.username;
    myPrivKey   = keys.privateKey;
    myPubKeyB64 = keys.publicKeyB64;

    sessionStorage.setItem("jwt_token", token);
    sessionStorage.setItem("username",  myUsername);

    toast("Welcome back!", "success");
    showApp();
    await loadUserList();
  } catch (e) {
    toast(e.message, "error");
  } finally {
    hideLoading();
  }
}

function logout() {
  token = myUsername = myPrivKey = myPubKeyB64 = activeChat = null;
  pubKeyCache = {};
  clearInterval(pollTimer);
  sessionStorage.clear();
  E2ECrypto.clearKeyPairFromSession();
  document.getElementById("chat-box").innerHTML = "";
  document.getElementById("users-list").innerHTML = "";
  showAuth();
}

// ── User list ─────────────────────────────────────────────────────────────────

async function loadUserList() {
  try {
    const users = await get(`${API}/auth/users`);
    const list  = document.getElementById("users-list");
    list.innerHTML = "";

    if (!users.length) {
      list.innerHTML = '<p class="no-users">No other users yet</p>';
      return;
    }

    users.forEach(u => {
      const item = document.createElement("div");
      item.className = "user-item";
      item.textContent = u.username;
      item.onclick = () => openChat(u.username);
      list.appendChild(item);
    });
  } catch (e) {
    console.error("Failed to load users:", e);
  }
}

// ── Conversation ──────────────────────────────────────────────────────────────

async function openChat(username) {
  activeChat = username;
  document.querySelectorAll(".user-item").forEach(el => el.classList.remove("active"));
  const items = document.querySelectorAll(".user-item");
  items.forEach(el => { if (el.textContent === username) el.classList.add("active"); });

  document.getElementById("chat-header").textContent = `🔐 Chat with ${username}`;
  document.getElementById("chat-input-area").classList.remove("hidden");
  document.getElementById("chat-box").innerHTML = `<div class="system-msg">Loading messages…</div>`;

  await fetchConversation(username);
  clearInterval(pollTimer);
  pollTimer = setInterval(() => fetchConversation(username), 4000);
}

async function fetchConversation(username) {
  try {
    const peerKey = await getPeerPublicKey(username);
    const data    = await get(`${API}/messages/conversation/${username}`);
    renderMessages(data.messages, peerKey);
  } catch (e) {
    console.error("Fetch error:", e);
  }
}

async function getPeerPublicKey(username) {
  if (pubKeyCache[username]) return pubKeyCache[username];
  const res = await get(`${API}/users/${username}/key`);
  pubKeyCache[username] = res.public_key;
  return res.public_key;
}

async function renderMessages(messages, peerPubKey) {
  const box = document.getElementById("chat-box");
  if (!messages.length) {
    box.innerHTML = `<div class="system-msg">🔐 No messages yet. Start a secure conversation!</div>`;
    return;
  }

  box.innerHTML = "";
  for (const msg of messages) {
    const isMine    = msg.sender === myUsername;
    const senderPub = isMine ? myPubKeyB64 : peerPubKey;

    let text = "";
    let decryptOk = true;
    try {
      text = await E2ECrypto.decryptMessage(
        { ciphertext: msg.ciphertext, nonce: msg.nonce, salt: msg.salt },
        myPrivKey,
        senderPub
      );
    } catch {
      text = "⚠️ Could not decrypt this message";
      decryptOk = false;
    }

    const div  = document.createElement("div");
    div.className = `message ${isMine ? "mine" : "theirs"}`;
    const time = new Date(msg.sent_at * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    div.innerHTML = `
      <div class="bubble ${decryptOk ? "" : "error"}">
        <span class="msg-text">${escHtml(text)}</span>
        <span class="msg-time">${time} 🔒</span>
      </div>`;
    box.appendChild(div);
  }
  box.scrollTop = box.scrollHeight;
}

// ── Send ──────────────────────────────────────────────────────────────────────

async function sendMessage() {
  const input = document.getElementById("msg-input");
  const text  = input.value.trim();
  if (!text || !activeChat) return;

  try {
    const peerPubKey = await getPeerPublicKey(activeChat);
    const encrypted  = await E2ECrypto.encryptMessage(text, myPrivKey, peerPubKey);

    await post(`${API}/messages/send`, {
      recipient:  activeChat,
      ciphertext: encrypted.ciphertext,
      nonce:      encrypted.nonce,
      salt:       encrypted.salt,
    });

    input.value = "";
    await fetchConversation(activeChat);
  } catch (e) {
    toast("Failed to send: " + e.message, "error");
  }
}

document.addEventListener("keydown", e => {
  if (e.key === "Enter" && !e.shiftKey && document.activeElement.id === "msg-input") {
    e.preventDefault();
    sendMessage();
  }
});

// ── Tab switching ─────────────────────────────────────────────────────────────

function switchAuthTab(tab) {
  document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
  document.querySelectorAll(".tab-panel").forEach(p => p.classList.add("hidden"));
  document.querySelector(`[data-tab="${tab}"]`).classList.add("active");
  document.getElementById(`${tab}-panel`).classList.remove("hidden");
}

// ── Utilities ─────────────────────────────────────────────────────────────────

async function post(url, body) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const res = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  const data = await res.json();
  if (!res.ok) throw new Error(data.detail || "Request failed");
  return data;
}

async function get(url) {
  const headers = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;
  const res = await fetch(url, { headers });
  const data = await res.json();
  if (!res.ok) throw new Error(data.detail || "Request failed");
  return data;
}

function val(id)  { return document.getElementById(id)?.value?.trim() || ""; }
function escHtml(s) { return s.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"); }

function toast(msg, type = "info") {
  const t = document.createElement("div");
  t.className = `toast toast-${type}`;
  t.textContent = msg;
  document.body.appendChild(t);
  setTimeout(() => t.remove(), 3500);
}

function showLoading(msg) {
  let el = document.getElementById("loading-overlay");
  if (!el) {
    el = document.createElement("div");
    el.id = "loading-overlay";
    document.body.appendChild(el);
  }
  el.innerHTML = `<div class="spinner"></div><p>${msg}</p>`;
  el.style.display = "flex";
}

function hideLoading() {
  const el = document.getElementById("loading-overlay");
  if (el) el.style.display = "none";
}
