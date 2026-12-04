/**
 * PhantomChat — Application Controller v3.1
 * ==========================================
 * Handles authentication, zero-knowledge vault unlock, authenticated WebSocket
 * relay, perfect-negotiation WebRTC P2P DataChannels, chunked 50MB file
 * transfers, ECDSA-verified PFS envelopes, and self-destructing message timers.
 */

const PhantomApp = (() => {
  "use strict";

  const loc = window.location;
  const API_BASE = `${loc.protocol}//${loc.host}/api`;
  const WS_BASE = `${loc.protocol === "https:" ? "wss:" : "ws:"}//${loc.host}/ws`;
  const RTC_CONFIG = { iceServers: [{ urls: "stun:stun.l.google.com:19302" }] };
  const CHUNK_SIZE = 128 * 1024; // 128 KB slices (safe for both WebRTC SCTP & WS)
  const MAX_FILE_BYTES = 50 * 1024 * 1024; // 50 MB

  const $ = (s) => document.querySelector(s);
  const $$ = (s) => document.querySelectorAll(s);

  const state = {
    userId: null,
    token: null,
    keys: null,
    ws: null,
    wsRetries: 0,
    reconnectTimer: null,
    closingIntentionally: false,
    presenceInterval: null,
    activeChat: null,
    contacts: [],
    messages: {},
    peerKeys: {},
    typingTimers: {},
    ttlTimers: {},
    rtcConnections: {},
    rtcDataChannels: {},
    makingOffer: {},
    pendingIceCandidates: {},
    incomingChunks: {},
    pendingFile: null,
    previewUrl: null,
    _unread: {},
    _sidebar: null,
  };

  let messageIdCounter = 0;
  let authMode = "register";

  // -------------------------------------------------------------------------
  // Initialization
  // -------------------------------------------------------------------------

  function init() {
    setupAuthScreen();
    setupChatScreen();
    setupFileHandlers();
    renderTTLSelector();
    PhantomUI.initPanicButton();
    PhantomUI.initScreenshotProtection();
    PhantomUI.initLightbox();
    PhantomUI.initEmojiPicker();
    PhantomUI.initAutoResize();
    state._sidebar = PhantomUI.initMobileSidebar();
    showScreen("auth");

    if (!PhantomCrypto.isSupported()) {
      const st = $("#auth-status");
      if (st) {
        st.textContent =
          "⚠ Secure context required: please open PhantomChat via https:// or http://localhost.";
        st.classList.add("error");
      }
    }
  }

  function showScreen(name) {
    $$(".screen").forEach((s) => s.classList.add("hidden"));
    $(`#${name}-screen`)?.classList.remove("hidden");
  }

  // -------------------------------------------------------------------------
  // Authentication & Session Lifecycle
  // -------------------------------------------------------------------------

  function setupAuthScreen() {
    const form = $("#auth-form");
    const hi = $("#handle-input");
    const pi = $("#password-input");
    const btn = $("#register-btn");
    const st = $("#auth-status");
    const av = $("#handle-availability");
    let checkTimer = null;

    const validateAuth = () => {
      const h = hi?.value.trim() || "";
      const p = pi?.value || "";
      if (btn) {
        btn.disabled =
          !PhantomCrypto.isSupported() ||
          h.length < 2 ||
          h.length > 24 ||
          p.length < 4 ||
          !/^[a-zA-Z0-9_]+$/.test(h);
      }
    };

    const checkHandleAvailability = (handle) => {
      clearTimeout(checkTimer);
      if (
        authMode !== "register" ||
        handle.length < 2 ||
        !/^[a-zA-Z0-9_]+$/.test(handle)
      ) {
        return;
      }
      checkTimer = setTimeout(async () => {
        try {
          const r = await fetch(`${API_BASE}/check/${encodeURIComponent(handle)}`);
          const d = await r.json();
          if (hi?.value.trim() !== handle || authMode !== "register") return;
          av.textContent = d.available
            ? "✓ Available"
            : "✗ Already registered (use Login)";
          av.className = `availability-indicator ${
            d.available ? "available" : "unavailable"
          }`;
        } catch {
          av.textContent = "⚠ Server unreachable";
          av.className = "availability-indicator unavailable";
        }
      }, 350);
    };

    $$("#auth-screen .auth-tab").forEach((tab) =>
      tab.addEventListener("click", () => {
        authMode = tab.dataset.mode;
        $$("#auth-screen .auth-tab").forEach((x) => x.classList.remove("active"));
        tab.classList.add("active");
        if (av) {
          av.textContent = "";
          av.className = "availability-indicator";
        }
        if (st && PhantomCrypto.isSupported()) {
          st.textContent = "";
          st.classList.remove("error");
        }
        if (hi) {
          hi.placeholder =
            authMode === "register" ? "Choose a handle..." : "Enter your handle...";
        }
        if (btn) {
          btn.textContent =
            authMode === "register" ? "Create Account & Enter" : "Login & Enter";
        }
        validateAuth();
        if (authMode === "register" && hi?.value.trim()) {
          checkHandleAvailability(hi.value.trim());
        }
      })
    );

    hi?.addEventListener("input", () => {
      validateAuth();
      const h = hi.value.trim();
      if (av) {
        av.textContent = "";
        av.className = "availability-indicator";
      }
      if (h.length > 0 && !/^[a-zA-Z0-9_]+$/.test(h)) {
        if (av) {
          av.textContent = "Use letters, numbers, or underscores only";
          av.className = "availability-indicator unavailable";
        }
        return;
      }
      checkHandleAvailability(h);
    });

    pi?.addEventListener("input", validateAuth);

    form?.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const h = hi?.value.trim() || "";
      const p = pi?.value || "";
      if (
        !PhantomCrypto.isSupported() ||
        h.length < 2 ||
        p.length < 4 ||
        !/^[a-zA-Z0-9_]+$/.test(h)
      ) {
        return;
      }
      if (btn) btn.disabled = true;
      if (st) {
        st.textContent = "";
        st.classList.remove("error");
      }
      try {
        if (authMode === "register") await doRegister(h, p);
        else await doLogin(h, p);
      } catch (e) {
        if (st) {
          st.textContent = `Error: ${e.message}`;
          st.classList.add("error");
        }
        validateAuth();
        hideAuthProgress();
      }
    });

    $("#logout-btn")?.addEventListener("click", async () => {
      const uid = state.userId;
      const tok = state.token;
      await cleanupSession();
      if (uid && tok) {
        fetch(`${API_BASE}/logout`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ user_id: uid, token: tok }),
        }).catch(() => {});
      }
      showToast("Logged out securely", "info");
      showScreen("auth");
    });

    $("#delete-account-btn")?.addEventListener("click", async () => {
      const pw = prompt("Enter password to permanently delete your account:");
      if (!pw) return;
      try {
        const r = await fetch(`${API_BASE}/delete-account`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ user_id: state.userId, password: pw }),
        });
        if (!r.ok) {
          const e = await r.json().catch(() => ({}));
          throw new Error(e.detail || "Deletion failed");
        }
        await cleanupSession();
        showToast("Account permanently deleted", "success");
        showScreen("auth");
      } catch (e) {
        showToast(`Delete failed: ${e.message}`, "error");
      }
    });
  }

  async function doRegister(handle, password) {
    showAuthProgress("Generating cryptographic identity...", 20);
    state.keys = await PhantomCrypto.generateKeyPairs();
    showAuthProgress("Encrypting zero-knowledge key vault...", 45);
    const vault = await PhantomCrypto.encryptKeyVault(password, state.keys);
    showAuthProgress("Exporting public keys...", 60);
    const ep = await PhantomCrypto.exportPublicKey(state.keys.ecdh.publicKey);
    const sp = await PhantomCrypto.exportPublicKey(state.keys.ecdsa.publicKey);
    showAuthProgress("Registering on blind relay...", 75);
    const r = await fetch(`${API_BASE}/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        user_id: handle,
        password: password,
        ecdh_public_key: ep,
        ecdsa_public_key: sp,
        encrypted_key_vault: vault,
      }),
    });
    if (!r.ok) {
      const e = await r.json().catch(() => ({}));
      throw new Error(extractErrorMessage(e, "Registration failed"));
    }
    const data = await r.json();
    showAuthProgress("Establishing secure channel...", 90);
    state.userId = handle;
    state.token = data.token;
    state.closingIntentionally = false;
    await connectWebSocket();
    showAuthProgress("Identity sealed. Entering PhantomChat...", 100);
    await sleep(350);
    enterChat();
  }

  async function doLogin(handle, password) {
    showAuthProgress("Authenticating...", 30);
    const r = await fetch(`${API_BASE}/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ user_id: handle, password: password }),
    });
    if (!r.ok) {
      const e = await r.json().catch(() => ({}));
      throw new Error(extractErrorMessage(e, "Login failed"));
    }
    const d = await r.json();
    showAuthProgress("Decrypting key vault locally...", 65);
    state.keys = await PhantomCrypto.decryptKeyVault(
      password,
      d.encrypted_key_vault
    );
    showAuthProgress("Establishing secure channel...", 88);
    state.userId = handle;
    state.token = d.token;
    state.closingIntentionally = false;
    await connectWebSocket();
    showAuthProgress("Welcome back. Entering PhantomChat...", 100);
    await sleep(350);
    enterChat();
  }

  function extractErrorMessage(errBody, fallback) {
    if (!errBody) return fallback;
    if (typeof errBody.detail === "string") return errBody.detail;
    if (Array.isArray(errBody.detail) && errBody.detail[0]?.msg) {
      return errBody.detail[0].msg;
    }
    return fallback;
  }

  async function cleanupSession() {
    state.closingIntentionally = true;
    clearTimeout(state.reconnectTimer);
    state.reconnectTimer = null;

    if (state.presenceInterval) {
      clearInterval(state.presenceInterval);
      state.presenceInterval = null;
    }

    Object.values(state.ttlTimers).forEach((iv) => clearInterval(iv));
    state.ttlTimers = {};

    Object.values(state.typingTimers).forEach((tm) => clearTimeout(tm));
    state.typingTimers = {};

    Object.values(state.messages).forEach((list) => {
      list.forEach((m) => {
        if (m.mediaUrl) URL.revokeObjectURL(m.mediaUrl);
      });
    });

    clearPendingFile();

    Object.keys(state.rtcDataChannels).forEach((rid) => {
      try {
        state.rtcDataChannels[rid]?.close();
      } catch {}
    });
    Object.keys(state.rtcConnections).forEach((rid) => {
      try {
        state.rtcConnections[rid]?.close();
      } catch {}
    });

    if (state.ws) {
      try {
        state.ws.onclose = null;
        state.ws.close(1000, "Client logout");
      } catch {}
      state.ws = null;
    }

    await PhantomCrypto.shredIdentityKeys(state.keys);

    state.userId = null;
    state.token = null;
    state.keys = null;
    state.wsRetries = 0;
    state.activeChat = null;
    state.contacts = [];
    state.messages = {};
    state.peerKeys = {};
    state.rtcConnections = {};
    state.rtcDataChannels = {};
    state.makingOffer = {};
    state.pendingIceCandidates = {};
    state.incomingChunks = {};
    state._unread = {};

    resetChatView();
    const contactList = $("#contact-list");
    if (contactList) contactList.innerHTML = "";
    const pi = $("#password-input");
    if (pi) pi.value = "";
    const av = $("#handle-availability");
    if (av) {
      av.textContent = "";
      av.className = "availability-indicator";
    }
    hideAuthProgress();
    const btn = $("#register-btn");
    if (btn) btn.disabled = true;
  }

  function resetChatView() {
    state.activeChat = null;
    const headerName = $("#chat-header-name");
    if (headerName) {
      headerName.textContent = "Select a contact";
      headerName.classList.add("muted");
    }
    $("#encryption-badge")?.classList.add("hidden");
    $("#webrtc-badge")?.classList.add("hidden");
    $("#mobile-back-btn")?.classList.add("hidden");
    $("#typing-indicator")?.classList.add("hidden");
    $("#message-input-area")?.classList.add("hidden");
    $("#messages-area")?.classList.add("hidden");
    const area = $("#messages-area");
    if (area) area.innerHTML = "";
    $("#chat-placeholder")?.classList.remove("hidden");
  }

  function showAuthProgress(text, pct) {
    const bar = $("#auth-progress-bar");
    const lbl = $("#auth-progress-label");
    const container = $("#auth-progress");
    container?.classList.remove("hidden");
    if (bar) bar.style.width = `${pct}%`;
    if (lbl) lbl.textContent = text;
  }

  function hideAuthProgress() {
    $("#auth-progress")?.classList.add("hidden");
  }

  // -------------------------------------------------------------------------
  // Chat Screen & Contacts
  // -------------------------------------------------------------------------

  function setupChatScreen() {
    $("#send-btn")?.addEventListener("click", sendMessage);
    $("#message-input")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        sendMessage();
      }
    });

    let lastTypingSent = 0;
    $("#message-input")?.addEventListener("input", () => {
      const now = Date.now();
      if (
        state.activeChat &&
        state.ws?.readyState === WebSocket.OPEN &&
        now - lastTypingSent > 1200
      ) {
        lastTypingSent = now;
        state.ws.send(
          JSON.stringify({ type: "typing", recipient_id: state.activeChat })
        );
      }
    });
  }

  function enterChat() {
    hideAuthProgress();
    showScreen("chat");
    const lbl = $("#current-user-label");
    if (lbl) lbl.textContent = state.userId;
    loadContacts();
    startPresencePolling();
    if (window.innerWidth <= 768 && !state.activeChat) {
      state._sidebar?.openSidebar();
    }
  }

  async function loadContacts() {
    if (!state.userId) return;
    try {
      const r = await fetch(`${API_BASE}/users`);
      if (!r.ok) return;
      const users = await r.json();
      state.contacts = users.filter((x) => x.user_id !== state.userId);
      renderContacts();
    } catch (e) {
      console.error("[Contacts]", e);
    }
  }

  function renderContacts() {
    const list = $("#contact-list");
    if (!list) return;
    list.innerHTML = "";
    if (state.contacts.length === 0) {
      list.innerHTML = `<div class="no-contacts"><div class="no-contacts-icon">👻</div><p>No other phantoms yet</p></div>`;
      return;
    }
    state.contacts.forEach((c) => {
      const el = document.createElement("div");
      el.className = `contact-item ${c.user_id === state.activeChat ? "active" : ""}`;
      el.id = `contact-${c.user_id}`;
      const unread = state._unread[c.user_id] || 0;
      el.innerHTML = `<div class="contact-avatar">${escapeHtml(
        c.user_id[0].toUpperCase()
      )}</div><div class="contact-info"><span class="contact-name">${escapeHtml(
        c.user_id
      )}</span><span class="contact-status ${
        c.online ? "online" : "offline"
      }"><span class="status-dot"></span>${
        c.online ? "Online" : "Offline"
      }</span></div>${
        unread > 0 ? `<span class="unread-badge">${unread}</span>` : ""
      }`;
      el.addEventListener("click", () => openChat(c.user_id));
      list.appendChild(el);
    });
  }

  function startPresencePolling() {
    if (state.presenceInterval) clearInterval(state.presenceInterval);
    state.presenceInterval = setInterval(loadContacts, 10000);
  }

  async function openChat(rid) {
    state.activeChat = rid;
    state._unread[rid] = 0;
    renderContacts();

    const headerName = $("#chat-header-name");
    if (headerName) {
      headerName.textContent = rid;
      headerName.classList.remove("muted");
    }
    $("#encryption-badge")?.classList.remove("hidden");
    $("#mobile-back-btn")?.classList.remove("hidden");
    $("#message-input-area")?.classList.remove("hidden");
    $("#chat-placeholder")?.classList.add("hidden");
    $("#messages-area")?.classList.remove("hidden");

    if (!state.typingTimers[rid]) {
      $("#typing-indicator")?.classList.add("hidden");
    }
    updateTransportBadge(rid);

    renderMessages(rid);
    await ensurePeerKeys(rid);
    $("#message-input")?.focus();

    if (state.ws?.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ type: "read_receipt", recipient_id: rid }));
    }
    state._sidebar?.closeSidebar();

    const contact = state.contacts.find((c) => c.user_id === rid);
    if (contact?.online) {
      startRTCExchange(rid).catch((e) => console.debug("[RTC]", e));
    }
  }

  async function ensurePeerKeys(rid, forceRefresh = false) {
    if (!forceRefresh && state.peerKeys[rid]) return state.peerKeys[rid];
    try {
      const r = await fetch(`${API_BASE}/keys/${encodeURIComponent(rid)}`);
      if (!r.ok) throw new Error("Recipient keys unavailable");
      const k = await r.json();
      const [ecdhPublic, ecdsaPublic] = await Promise.all([
        PhantomCrypto.importECDHPublicKey(k.ecdh_public_key),
        PhantomCrypto.importECDSAPublicKey(k.ecdsa_public_key),
      ]);
      state.peerKeys[rid] = { ecdhPublic, ecdsaPublic };
      return state.peerKeys[rid];
    } catch (e) {
      console.error("[KeyExchange]", e);
      return null;
    }
  }

  // -------------------------------------------------------------------------
  // Sending & Receiving Messages (with Chunking for up to 50MB)
  // -------------------------------------------------------------------------

  async function sendMessage() {
    const input = $("#message-input");
    const text = input?.value.trim() || "";
    const attached = state.pendingFile;
    if ((!text && !attached) || !state.activeChat) return;

    const rid = state.activeChat;
    const ttl = getCurrentTTL();
    const sendBtn = $("#send-btn");
    if (sendBtn) sendBtn.disabled = true;

    try {
      const peer = await ensurePeerKeys(rid);
      if (!peer) throw new Error("Recipient not found");

      const env = await PhantomCrypto.buildSealedEnvelope({
        senderId: state.userId,
        recipientId: rid,
        text: text,
        ttl,
        ecdsaPrivate: state.keys.ecdsa.privateKey,
        recipientEcdhPublic: peer.ecdhPublic,
        mediaBuffer: attached?.buffer || null,
        mediaType: attached?.type || null,
        fileName: attached?.name || null,
      });

      const deliveredViaP2P = await dispatchEnvelope(rid, env);

      const mediaType = attached
        ? attached.type || "application/octet-stream"
        : null;
      const localMediaUrl = attached
        ? URL.createObjectURL(new Blob([attached.buffer], { type: mediaType }))
        : null;

      addMessage(rid, {
        id: ++messageIdCounter,
        senderId: state.userId,
        text: text,
        timestamp: Date.now(),
        ttl,
        remainingTtl: ttl,
        isMine: true,
        delivered: deliveredViaP2P,
        read: false,
        hasMedia: Boolean(attached),
        mediaUrl: localMediaUrl,
        mediaType: mediaType,
        fileName: attached?.name || null,
      });

      if (input) {
        input.value = "";
        PhantomUI.autoResize(input);
      }
      clearPendingFile();
      input?.focus();
    } catch (e) {
      console.error("[Send]", e);
      showToast(`Send failed: ${e.message}`, "error");
    } finally {
      if (sendBtn) sendBtn.disabled = false;
    }
  }

  async function dispatchEnvelope(rid, env) {
    const serialized = JSON.stringify(env);
    const dc = state.rtcDataChannels[rid];

    if (dc && dc.readyState === "open") {
      try {
        await sendSerializedOverDC(dc, rid, serialized);
        return true;
      } catch (err) {
        console.warn("[DC fallback to WS]", err);
      }
    }

    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) {
      throw new Error("Disconnected from relay server");
    }

    await sendSerializedOverWS(rid, serialized);
    return false;
  }

  function generateTransferId() {
    const arr = new Uint32Array(2);
    window.crypto.getRandomValues(arr);
    return `${arr[0].toString(36)}-${arr[1].toString(36)}`;
  }

  async function sendSerializedOverDC(dc, rid, serialized) {
    if (serialized.length <= CHUNK_SIZE) {
      dc.send(serialized);
      return;
    }
    const transferId = generateTransferId();
    const totalChunks = Math.ceil(serialized.length / CHUNK_SIZE);
    dc.bufferedAmountLowThreshold = 65536;

    for (let i = 0; i < totalChunks; i++) {
      if (dc.readyState !== "open") {
        throw new Error("DataChannel closed during transfer");
      }
      if (dc.bufferedAmount > 512 * 1024) {
        await waitForDCBufferLow(dc);
      }
      const slice = serialized.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE);
      dc.send(
        JSON.stringify({
          type: "chunk",
          recipient_id: rid,
          transfer_id: transferId,
          chunk_index: i,
          total_chunks: totalChunks,
          data: slice,
        })
      );
    }
  }

  function waitForDCBufferLow(dc) {
    return new Promise((resolve, reject) => {
      if (dc.bufferedAmount <= 65536) {
        resolve();
        return;
      }
      const onLow = () => {
        cleanup();
        resolve();
      };
      const onClose = () => {
        cleanup();
        reject(new Error("DataChannel closed"));
      };
      const timer = setTimeout(() => {
        cleanup();
        resolve();
      }, 5000);
      const cleanup = () => {
        clearTimeout(timer);
        dc.removeEventListener("bufferedamountlow", onLow);
        dc.removeEventListener("close", onClose);
        dc.removeEventListener("error", onClose);
      };
      dc.addEventListener("bufferedamountlow", onLow, { once: true });
      dc.addEventListener("close", onClose, { once: true });
      dc.addEventListener("error", onClose, { once: true });
    });
  }

  async function sendSerializedOverWS(rid, serialized) {
    if (serialized.length <= CHUNK_SIZE) {
      state.ws.send(serialized);
      return;
    }
    const transferId = generateTransferId();
    const totalChunks = Math.ceil(serialized.length / CHUNK_SIZE);
    for (let i = 0; i < totalChunks; i++) {
      if (!state.ws || state.ws.readyState !== WebSocket.OPEN) {
        throw new Error("WebSocket closed during transfer");
      }
      const slice = serialized.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE);
      state.ws.send(
        JSON.stringify({
          type: "chunk",
          recipient_id: rid,
          transfer_id: transferId,
          chunk_index: i,
          total_chunks: totalChunks,
          data: slice,
        })
      );
      if (i % 8 === 7) await sleep(0);
    }
  }

  function handleIncomingChunk(d, fallbackSenderId = null) {
    const sid = d.sender_id || fallbackSenderId;
    const tid = d.transfer_id;
    const idx = d.chunk_index;
    const total = d.total_chunks;
    if (
      !sid ||
      !tid ||
      typeof idx !== "number" ||
      typeof total !== "number" ||
      total <= 0 ||
      idx < 0 ||
      idx >= total ||
      typeof d.data !== "string"
    ) {
      return;
    }

    const key = `${sid}:${tid}`;
    let entry = state.incomingChunks[key];
    if (!entry) {
      entry = {
        parts: new Array(total),
        received: 0,
        total,
        timer: setTimeout(() => {
          delete state.incomingChunks[key];
        }, 120000),
      };
      state.incomingChunks[key] = entry;
    }

    if (entry.parts[idx] === undefined) {
      entry.parts[idx] = d.data;
      entry.received++;
    }

    if (entry.received === entry.total) {
      clearTimeout(entry.timer);
      delete state.incomingChunks[key];
      try {
        const fullEnvelope = JSON.parse(entry.parts.join(""));
        fullEnvelope.sender_id = sid;
        handleIncomingMessage(fullEnvelope);
      } catch (e) {
        console.error("[Chunk Reassembly]", e);
      }
    }
  }

  function getCurrentTTL() {
    const s = $("#ttl-select");
    if (!s) return 30;
    if (s.value === "custom") {
      const c = $("#ttl-custom-input");
      const parsed = parseInt(c?.value, 10);
      if (Number.isNaN(parsed)) return 30;
      return Math.min(86400, Math.max(5, parsed));
    }
    return parseInt(s.value, 10) || 30;
  }

  function addMessage(cid, msg) {
    if (!state.messages[cid]) state.messages[cid] = [];
    state.messages[cid].push(msg);
    if (cid === state.activeChat) appendMessageToDOM(msg);
    startTTLTimer(cid, msg);
  }

  function renderMessages(rid) {
    const area = $("#messages-area");
    if (!area) return;
    area.innerHTML = "";
    const msgs = state.messages[rid] || [];
    if (msgs.length === 0) {
      area.innerHTML = `<div class="no-messages-yet"><span class="nmy-icon">🔐</span><span class="nmy-text">No messages yet. Say hello!</span></div>`;
      return;
    }
    msgs.forEach((x) => appendMessageToDOM(x));
  }

  function appendMessageToDOM(msg) {
    const area = $("#messages-area");
    if (!area) return;
    const nmy = area.querySelector(".no-messages-yet");
    if (nmy) nmy.remove();

    const el = document.createElement("div");
    el.className = `message-bubble ${msg.isMine ? "sent" : "received"}`;
    el.id = `msg-${msg.id}`;

    const ts = new Date(msg.timestamp).toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    });

    let mediaHtml = "";
    if (msg.hasMedia && msg.mediaUrl) {
      const mt = msg.mediaType || "";
      if (mt.startsWith("video/")) {
        mediaHtml = `<div class="message-image-container"><video src="${msg.mediaUrl}" class="message-video" controls preload="metadata"></video></div>`;
      } else if (mt.startsWith("image/")) {
        mediaHtml = `<div class="message-image-container"><img src="${msg.mediaUrl}" class="message-image" alt="Encrypted"></div>`;
      } else {
        const fn = msg.fileName || "file";
        mediaHtml = `<a href="${msg.mediaUrl}" download="${escapeHtml(
          fn
        )}" class="message-file"><span class="file-icon">📄</span><div class="file-info"><div class="file-name">${escapeHtml(
          fn
        )}</div></div><span class="file-download">⬇</span></a>`;
      }
    }

    const rem = msg.remainingTtl ?? msg.ttl;
    const circumference = 50.27;
    const offset = circumference * (1 - rem / msg.ttl);
    const receiptMark = msg.read ? "✓✓" : "✓";
    const receiptClass = msg.read ? "read" : "delivered";

    el.innerHTML = `<div class="message-header"><span class="message-sender">${
      msg.isMine ? "You" : escapeHtml(msg.senderId)
    }</span><span class="message-lock">🔒</span><span class="pfs-badge">PFS</span></div>${
      msg.text ? `<div class="message-text">${escapeHtml(msg.text)}</div>` : ""
    }${mediaHtml}<div class="message-footer"><span class="message-time">${ts}${
      msg.isMine
        ? `<span class="read-receipt ${receiptClass}" id="rr-${msg.id}">${receiptMark}</span>`
        : ""
    }</span><span class="ttl-countdown" id="ttl-${msg.id}"><svg class="ttl-ring" viewBox="0 0 20 20"><circle class="ttl-ring-bg" cx="10" cy="10" r="8"/><circle class="ttl-ring-progress" cx="10" cy="10" r="8" id="ttl-ring-${
      msg.id
    }" style="stroke-dashoffset:${offset}"/></svg><span class="ttl-text" id="ttl-text-${
      msg.id
    }">${formatTTL(rem)}</span></span></div>`;

    if (msg.hasMedia && (msg.mediaType || "").startsWith("image/")) {
      el.querySelector(".message-image")?.addEventListener("click", (e) => {
        e.stopPropagation();
        PhantomUI.openLightbox(msg.mediaUrl);
      });
    }

    area.appendChild(el);
    area.scrollTop = area.scrollHeight;
  }

  function startTTLTimer(cid, msg) {
    let rem = msg.remainingTtl ?? msg.ttl;
    const circumference = 50.27;
    const iv = setInterval(() => {
      rem--;
      msg.remainingTtl = rem;
      const te = $(`#ttl-text-${msg.id}`);
      const rg = $(`#ttl-ring-${msg.id}`);
      if (te) te.textContent = formatTTL(rem);
      if (rg) rg.style.strokeDashoffset = circumference * (1 - rem / msg.ttl);

      if (rem <= 0) {
        clearInterval(iv);
        delete state.ttlTimers[msg.id];
        const el = $(`#msg-${msg.id}`);
        if (el) {
          el.classList.add("dissolving");
          setTimeout(() => {
            el.remove();
            if (
              cid === state.activeChat &&
              (state.messages[cid]?.length || 0) === 0
            ) {
              renderMessages(cid);
            }
          }, 800);
        }
        const ms = state.messages[cid];
        if (ms) {
          const i = ms.findIndex((x) => x.id === msg.id);
          if (i !== -1) ms.splice(i, 1);
        }
        if (msg.mediaUrl) {
          URL.revokeObjectURL(msg.mediaUrl);
          msg.mediaUrl = null;
        }
        if (msg.sharedKey) {
          PhantomCrypto.shredKey(msg.sharedKey);
          msg.sharedKey = null;
        }
      }
    }, 1000);
    state.ttlTimers[msg.id] = iv;
  }

  function formatTTL(s) {
    if (s <= 0) return "0s";
    if (s < 60) return `${s}s`;
    if (s < 3600) {
      const m = Math.floor(s / 60);
      const r = s % 60;
      return r > 0 ? `${m}m ${r}s` : `${m}m`;
    }
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return m > 0 ? `${h}h ${m}m` : `${h}h`;
  }

  async function handleIncomingMessage(data, fallbackSenderId = null) {
    const sid = data.sender_id || fallbackSenderId;
    if (!sid || !state.keys) return;

    try {
      let peer = await ensurePeerKeys(sid);
      let opened;
      try {
        opened = await PhantomCrypto.openSealedEnvelope(
          data,
          state.keys.ecdh.privateKey,
          peer?.ecdsaPublic || null
        );
      } catch (verifyErr) {
        // Handle edge case where contact re-registered with fresh keys
        peer = await ensurePeerKeys(sid, true);
        opened = await PhantomCrypto.openSealedEnvelope(
          data,
          state.keys.ecdh.privateKey,
          peer?.ecdsaPublic || null
        );
      }

      if (!state.contacts.some((c) => c.user_id === sid)) {
        loadContacts();
      }

      const safeTtl = Math.min(86400, Math.max(5, parseInt(opened.ttl, 10) || 30));

      addMessage(sid, {
        id: ++messageIdCounter,
        senderId: sid,
        text: opened.text,
        timestamp: opened.timestamp || Date.now(),
        ttl: safeTtl,
        remainingTtl: safeTtl,
        isMine: false,
        sharedKey: opened.sharedKey,
        hasMedia: opened.hasMedia,
        mediaUrl: opened.mediaBlob ? URL.createObjectURL(opened.mediaBlob) : null,
        mediaType: opened.mediaType,
        fileName: opened.fileName,
      });

      if (sid !== state.activeChat) {
        state._unread[sid] = (state._unread[sid] || 0) + 1;
        renderContacts();
        playNotificationSound();
        showToast(`New message from ${sid}`, "info");
        highlightContact(sid);
      } else if (state.ws?.readyState === WebSocket.OPEN) {
        state.ws.send(JSON.stringify({ type: "read_receipt", recipient_id: sid }));
      }
    } catch (e) {
      console.error("[Decrypt]", e);
    }
  }

  function handleReceipt(d) {
    if (!d.delivered) return;
    const ms = state.messages[d.recipient_id] || [];
    ms.forEach((m) => {
      if (m.isMine) m.delivered = true;
    });
  }

  function handleReadReceipt(data) {
    const ms = state.messages[data.sender_id] || [];
    ms.forEach((m) => {
      if (m.isMine) {
        m.read = true;
        const r = $(`#rr-${m.id}`);
        if (r) {
          r.textContent = "✓✓";
          r.classList.remove("delivered");
          r.classList.add("read");
        }
      }
    });
  }

  // -------------------------------------------------------------------------
  // WebSocket Connection & Routing
  // -------------------------------------------------------------------------

  function connectWebSocket() {
    return new Promise((resolve, reject) => {
      if (!state.userId || !state.token) {
        reject(new Error("Missing credentials"));
        return;
      }

      let settled = false;
      const url = `${WS_BASE}/${encodeURIComponent(
        state.userId
      )}?token=${encodeURIComponent(state.token)}`;
      const ws = new WebSocket(url);
      state.ws = ws;

      ws.onopen = () => {
        if (state.ws !== ws) return;
        state.wsRetries = 0;
        updateConnectionStatus(true);
        if (!settled) {
          settled = true;
          resolve();
        }
      };

      ws.onmessage = (e) => {
        try {
          routeWSMessage(JSON.parse(e.data));
        } catch (x) {
          console.error("[WS]", x);
        }
      };

      ws.onclose = (ev) => {
        if (state.ws !== ws) return;
        updateConnectionStatus(false);

        if (!settled) {
          settled = true;
          reject(new Error(ev.reason || "WebSocket connection closed"));
        }

        if (state.closingIntentionally) return;

        if (ev.code === 4001 || ev.code === 4002 || ev.code === 4003) {
          const msg =
            ev.code === 4002
              ? "Session opened in another window"
              : ev.code === 4003
              ? "Account deleted"
              : "Session expired — please log in again";
          showToast(msg, "info");
          cleanupSession().then(() => showScreen("auth"));
          return;
        }

        scheduleReconnect();
      };

      ws.onerror = () => {
        if (!settled) {
          settled = true;
          reject(new Error("Unable to connect to relay server"));
        }
      };
    });
  }

  function scheduleReconnect() {
    if (!state.userId || state.closingIntentionally || state.reconnectTimer) {
      return;
    }
    const delay = Math.min(1000 * Math.pow(2, state.wsRetries), 30000);
    state.wsRetries++;
    showToast(`Reconnecting in ${delay / 1000}s...`, "info");
    state.reconnectTimer = setTimeout(() => {
      state.reconnectTimer = null;
      if (
        state.userId &&
        !state.closingIntentionally &&
        (!state.ws || state.ws.readyState === WebSocket.CLOSED)
      ) {
        connectWebSocket().catch(() => scheduleReconnect());
      }
    }, delay);
  }

  function routeWSMessage(d) {
    switch (d.type) {
      case "message":
      case "image":
      case "file":
        handleIncomingMessage(d);
        break;
      case "chunk":
        handleIncomingChunk(d);
        break;
      case "presence":
        handlePresence(d);
        break;
      case "user_deleted":
        handleUserDeleted(d);
        break;
      case "typing":
        handleTypingIndicator(d);
        break;
      case "receipt":
        handleReceipt(d);
        break;
      case "read_receipt":
        handleReadReceipt(d);
        break;
      case "webrtc_offer":
        handleRTCOffer(d);
        break;
      case "webrtc_answer":
        handleRTCAnswer(d);
        break;
      case "webrtc_ice":
        handleRTCICE(d);
        break;
      case "pong":
        break;
      case "error":
        if (d.message) showToast(d.message, "error");
        break;
      default:
        console.debug("[WS] Unhandled event:", d.type);
    }
  }

  function handlePresence(d) {
    const c = state.contacts.find((x) => x.user_id === d.user_id);
    if (c) {
      const wasOffline = !c.online;
      c.online = d.online;
      renderContacts();
      if (d.online && wasOffline) {
        showToast(`${d.user_id} is now online`, "info");
        if (d.user_id === state.activeChat) {
          startRTCExchange(d.user_id).catch(() => {});
        }
      }
      if (!d.online) {
        closePeerRTC(d.user_id);
        updateTransportBadge(d.user_id);
      }
    } else {
      loadContacts();
    }
  }

  function handleUserDeleted(d) {
    const uid = d.user_id;
    if (!uid) return;
    closePeerRTC(uid);
    delete state.peerKeys[uid];
    delete state._unread[uid];
    state.contacts = state.contacts.filter((c) => c.user_id !== uid);
    renderContacts();
    if (state.activeChat === uid) {
      resetChatView();
      showToast(`${uid} deleted their account`, "info");
    }
  }

  function handleTypingIndicator(d) {
    const sid = d.sender_id;
    if (!sid) return;
    clearTimeout(state.typingTimers[sid]);
    if (sid === state.activeChat) {
      $("#typing-indicator")?.classList.remove("hidden");
    }
    state.typingTimers[sid] = setTimeout(() => {
      delete state.typingTimers[sid];
      if (sid === state.activeChat) {
        $("#typing-indicator")?.classList.add("hidden");
      }
    }, 3000);
  }

  function updateConnectionStatus(online) {
    const el = $("#connection-status");
    if (el) {
      el.className = `connection-status ${online ? "connected" : "disconnected"}`;
    }
  }

  function highlightContact(uid) {
    const el = $(`#contact-${uid}`);
    if (el) {
      el.classList.add("has-new-message");
      setTimeout(() => el.classList.remove("has-new-message"), 5000);
    }
  }

  function playNotificationSound() {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ac = new AudioCtx();
      const o = ac.createOscillator();
      const g = ac.createGain();
      o.connect(g);
      g.connect(ac.destination);
      o.frequency.setValueAtTime(800, ac.currentTime);
      g.gain.setValueAtTime(0.08, ac.currentTime);
      g.gain.exponentialRampToValueAtTime(0.005, ac.currentTime + 0.25);
      o.onended = () => {
        ac.close().catch(() => {});
      };
      o.start(ac.currentTime);
      o.stop(ac.currentTime + 0.25);
    } catch {}
  }

  // -------------------------------------------------------------------------
  // TTL Selector & File Attachment Handlers
  // -------------------------------------------------------------------------

  function renderTTLSelector() {
    const s = $("#ttl-select");
    if (!s) return;
    [
      { l: "30s", v: 30 },
      { l: "1m", v: 60 },
      { l: "5m", v: 300 },
      { l: "15m", v: 900 },
      { l: "1h", v: 3600 },
      { l: "Custom", v: "custom" },
    ].forEach((o) => {
      const op = document.createElement("option");
      op.value = o.v;
      op.textContent = o.l;
      s.appendChild(op);
    });
    s.addEventListener("change", () => {
      const cc = $("#ttl-custom-container");
      if (cc) cc.classList.toggle("hidden", s.value !== "custom");
    });
  }

  function setupFileHandlers() {
    const ab = $("#attach-btn");
    const fi = $("#file-input");
    const cb = $("#cancel-image-btn");
    ab?.addEventListener("click", () => fi?.click());
    fi?.addEventListener("change", (e) => {
      const f = e.target.files?.[0];
      if (!f) return;
      if (f.size > MAX_FILE_BYTES) {
        showToast("File too large (max 50MB)", "error");
        fi.value = "";
        return;
      }
      const reader = new FileReader();
      reader.onload = (ev) => {
        clearPendingFile();
        state.pendingFile = {
          file: f,
          buffer: ev.target.result,
          type: f.type || "application/octet-stream",
          name: f.name || "attachment",
          size: f.size,
        };
        showFilePreview();
      };
      reader.onerror = () => {
        showToast("Failed to read selected file", "error");
      };
      reader.readAsArrayBuffer(f);
    });
    cb?.addEventListener("click", clearPendingFile);
  }

  function showFilePreview() {
    const bar = $("#image-preview-bar");
    const thumb = $("#image-preview-thumb");
    const nameEl = $("#image-preview-name");
    const sizeEl = $("#image-preview-size");
    if (!state.pendingFile || !bar || !thumb) return;

    if (state.previewUrl) {
      URL.revokeObjectURL(state.previewUrl);
      state.previewUrl = null;
    }

    if (state.pendingFile.type.startsWith("image/")) {
      state.previewUrl = URL.createObjectURL(
        new Blob([state.pendingFile.buffer], { type: state.pendingFile.type })
      );
      thumb.src = state.previewUrl;
    } else if (state.pendingFile.type.startsWith("video/")) {
      thumb.src =
        "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='70'>🎬</text></svg>";
    } else {
      thumb.src =
        "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='70'>📄</text></svg>";
    }

    if (nameEl) nameEl.textContent = state.pendingFile.name;
    if (sizeEl) {
      const kb = state.pendingFile.size / 1024;
      sizeEl.textContent =
        kb >= 1024 ? `${(kb / 1024).toFixed(1)} MB` : `${kb.toFixed(1)} KB`;
    }
    bar.classList.remove("hidden");
  }

  function clearPendingFile() {
    state.pendingFile = null;
    if (state.previewUrl) {
      URL.revokeObjectURL(state.previewUrl);
      state.previewUrl = null;
    }
    $("#image-preview-bar")?.classList.add("hidden");
    const fi = $("#file-input");
    if (fi) fi.value = "";
  }

  // -------------------------------------------------------------------------
  // UI Utilities & Heartbeat
  // -------------------------------------------------------------------------

  function showToast(msg, type = "info") {
    const c = $("#toast-container");
    if (!c) return;
    const t = document.createElement("div");
    t.className = `toast toast-${type}`;
    t.textContent = msg;
    c.appendChild(t);
    requestAnimationFrame(() => t.classList.add("show"));
    setTimeout(() => {
      t.classList.add("hide");
      setTimeout(() => t.remove(), 400);
    }, 3000);
  }

  function escapeHtml(s) {
    const d = document.createElement("div");
    d.textContent = s ?? "";
    return d.innerHTML;
  }

  function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
  }

  setInterval(() => {
    if (state.ws?.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify({ type: "ping" }));
    }
  }, 30000);

  // -------------------------------------------------------------------------
  // WebRTC P2P DataChannel (Perfect Negotiation + ICE Queueing)
  // -------------------------------------------------------------------------

  function closePeerRTC(rid) {
    try {
      state.rtcDataChannels[rid]?.close();
    } catch {}
    try {
      state.rtcConnections[rid]?.close();
    } catch {}
    delete state.rtcDataChannels[rid];
    delete state.rtcConnections[rid];
    delete state.makingOffer[rid];
    delete state.pendingIceCandidates[rid];
  }

  function updateTransportBadge(rid) {
    if (rid !== state.activeChat) return;
    const badge = $("#webrtc-badge");
    if (!badge) return;
    badge.classList.remove("hidden");
    const dc = state.rtcDataChannels[rid];
    if (dc && dc.readyState === "open") {
      badge.textContent = "P2P";
      badge.className = "webrtc-badge p2p";
    } else {
      badge.textContent = "RELAY";
      badge.className = "webrtc-badge relay";
    }
  }

  function initWebRTC(rid) {
    if (typeof RTCPeerConnection === "undefined") return null;

    const existing = state.rtcConnections[rid];
    if (existing) {
      if (
        existing.connectionState !== "closed" &&
        existing.connectionState !== "failed"
      ) {
        return existing;
      }
      closePeerRTC(rid);
    }

    const pc = new RTCPeerConnection(RTC_CONFIG);
    state.rtcConnections[rid] = pc;
    state.pendingIceCandidates[rid] = [];

    pc.onicecandidate = (e) => {
      if (e.candidate && state.ws?.readyState === WebSocket.OPEN) {
        state.ws.send(
          JSON.stringify({
            type: "webrtc_ice",
            recipient_id: rid,
            candidate: e.candidate,
          })
        );
      }
    };

    pc.onconnectionstatechange = () => {
      if (
        pc.connectionState === "failed" ||
        pc.connectionState === "closed"
      ) {
        if (state.rtcConnections[rid] === pc) {
          closePeerRTC(rid);
        }
      }
      updateTransportBadge(rid);
    };

    pc.ondatachannel = (e) => setupDC(rid, e.channel);
    return pc;
  }

  function setupDC(rid, ch) {
    state.rtcDataChannels[rid] = ch;
    ch.onopen = () => {
      updateTransportBadge(rid);
    };
    ch.onclose = () => {
      if (state.rtcDataChannels[rid] === ch) {
        delete state.rtcDataChannels[rid];
      }
      updateTransportBadge(rid);
    };
    ch.onmessage = (e) => {
      try {
        const parsed = JSON.parse(e.data);
        if (parsed.type === "chunk") {
          handleIncomingChunk(parsed, rid);
        } else {
          parsed.sender_id = rid;
          handleIncomingMessage(parsed, rid);
        }
      } catch (x) {
        console.error("[DC]", x);
      }
    };
  }

  async function flushPendingCandidates(rid) {
    const pc = state.rtcConnections[rid];
    const queue = state.pendingIceCandidates[rid];
    if (!pc || !queue || !pc.remoteDescription) return;
    state.pendingIceCandidates[rid] = [];
    for (const cand of queue) {
      try {
        await pc.addIceCandidate(new RTCIceCandidate(cand));
      } catch (e) {
        console.debug("[ICE flush]", e);
      }
    }
  }

  async function startRTCExchange(rid) {
    if (!state.ws || state.ws.readyState !== WebSocket.OPEN) return;
    const existingDc = state.rtcDataChannels[rid];
    if (
      existingDc &&
      (existingDc.readyState === "open" || existingDc.readyState === "connecting")
    ) {
      return;
    }

    const pc = initWebRTC(rid);
    if (!pc || pc.signalingState !== "stable" || state.makingOffer[rid]) {
      return;
    }

    try {
      state.makingOffer[rid] = true;
      const dc = pc.createDataChannel("phantom");
      setupDC(rid, dc);
      const offer = await pc.createOffer();
      if (pc.signalingState !== "stable") return;
      await pc.setLocalDescription(offer);
      state.ws.send(
        JSON.stringify({
          type: "webrtc_offer",
          recipient_id: rid,
          offer: pc.localDescription,
        })
      );
    } catch (e) {
      console.debug("[RTC Offer]", e);
    } finally {
      state.makingOffer[rid] = false;
    }
  }

  async function handleRTCOffer(d) {
    const sid = d.sender_id;
    if (!sid || !d.offer || !state.ws || state.ws.readyState !== WebSocket.OPEN) {
      return;
    }
    const pc = initWebRTC(sid);
    if (!pc) return;

    const polite = state.userId < sid;
    const offerCollision =
      state.makingOffer[sid] || pc.signalingState !== "stable";

    if (offerCollision && !polite) {
      return;
    }

    try {
      if (offerCollision) {
        await pc.setLocalDescription({ type: "rollback" });
      }
      await pc.setRemoteDescription(new RTCSessionDescription(d.offer));
      await flushPendingCandidates(sid);
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      state.ws.send(
        JSON.stringify({
          type: "webrtc_answer",
          recipient_id: sid,
          answer: pc.localDescription,
        })
      );
    } catch (e) {
      console.debug("[RTC HandleOffer]", e);
    }
  }

  async function handleRTCAnswer(d) {
    const sid = d.sender_id;
    const pc = state.rtcConnections[sid];
    if (!pc || !d.answer || pc.signalingState !== "have-local-offer") return;
    try {
      await pc.setRemoteDescription(new RTCSessionDescription(d.answer));
      await flushPendingCandidates(sid);
    } catch (e) {
      console.debug("[RTC HandleAnswer]", e);
    }
  }

  async function handleRTCICE(d) {
    const sid = d.sender_id;
    if (!sid || !d.candidate) return;
    const pc = state.rtcConnections[sid];
    if (!pc) return;
    if (pc.remoteDescription && pc.remoteDescription.type) {
      try {
        await pc.addIceCandidate(new RTCIceCandidate(d.candidate));
      } catch (e) {
        console.debug("[RTC ICE]", e);
      }
    } else {
      if (!state.pendingIceCandidates[sid]) state.pendingIceCandidates[sid] = [];
      state.pendingIceCandidates[sid].push(d.candidate);
    }
  }

  return { init };
})();

document.addEventListener("DOMContentLoaded", PhantomApp.init);
