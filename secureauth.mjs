// secureauth.mjs - browser client for the SecureAuth library.
//
// OPAQUE protocol is delegated to ./opaque.mjs (byte-compatible with
// github.com/bytemare/opaque, ristretto255-SHA512 / SHA-512 / Argon2id).

import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";

import {
  createClientState,
  opaqueStartRegistration,
  opaqueFinishRegistration,
  opaqueStartLogin,
  opaqueFinishLogin,
} from "/static/opaque.mjs";

// ===========================================================================
// Protocol constants
// ===========================================================================

const KSF_PARAMS = { t: 3, m: 65536, p: 4 };
const KSF_LENGTH = 64;
const KSF_SALT_LENGTH = 32;

const OPAQUE_CONTEXT = new Uint8Array(0);

const HKDF_SALT = new TextEncoder().encode("SecureAuth HKDF salt v1");

// ===========================================================================
// State
// ===========================================================================

const state = {
  serverId: null,
  tlsEndPoint: null,
  sessionId: null,
  sessionKeyRaw: null,
  rsaPrivateKey: null,
  rsaSigningKey: null,
  rsaPublicKey: null,
  rsaPrivateKeyPkcs8: null,
  rsaSigningKeyPkcs8: null,
  userID: null,
  bootstrapToken: null,
  initPromise: null,
  bootstrapInProgress: false,
  masterkeyCache: {},
  // Short-lived reauth token; cleared on logout.
  reauthToken: null,
};

// Reload continuity: private material is AES-GCM encrypted with a non-extractable
// wrapping CryptoKey, scoped to this tab and the exact authenticated server session.
// Ciphertext stays in tab-scoped sessionStorage; IndexedDB holds only the wrapping key.
// The capability is deleted on lock/logout and never restores content masterkeys.
const RESUME_SLOT = 'sealspace.crypto-resume.v1:' + new URL(import.meta.url).host;
function resumeDB() {
 return new Promise((resolve,reject)=>{
  const q=indexedDB.open('sealspace-session-keys-v1',1);
  q.onupgradeneeded=()=>q.result.createObjectStore('sessions');
  q.onsuccess=()=>resolve(q.result);q.onerror=()=>reject(q.error);
 });
}
async function resumeStore(mode, action) {
 const db=await resumeDB();
 try{return await new Promise((resolve,reject)=>{
  const tx=db.transaction('sessions',mode),req=action(tx.objectStore('sessions'));
  tx.oncomplete=()=>resolve(req.result);tx.onerror=()=>reject(tx.error);tx.onabort=()=>reject(tx.error);
 });}finally{db.close();}
}
export async function forgetReloadSession() {
 let id;try{const saved=JSON.parse(sessionStorage.getItem(RESUME_SLOT)||'null');id=saved?.id;sessionStorage.removeItem(RESUME_SLOT);}catch{try{sessionStorage.removeItem(RESUME_SLOT);}catch{}}
 if(id)try{await resumeStore('readwrite',s=>s.delete(id));}catch{}
}
export async function saveReloadSession() {
 if(!state.userID||!state.rsaPrivateKey||!state.rsaSigningKey)return false;
 try {
  const live=await jsonFetch('/api/session-context');
  if(live.username!==state.userID)return false;
  const previous=JSON.parse(sessionStorage.getItem(RESUME_SLOT)||'null');
  const id=previous?.id||crypto.randomUUID();
  const wrapKey=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  const nonce=randomBytes(12),payload=SecureAuth.exportSession();
  if(!payload)return false;
  const plain=utf8(JSON.stringify(payload));
  let ciphertext;
  try{ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:utf8(live.fingerprint)},wrapKey,plain);}finally{plain.fill(0);}
  await resumeStore('readwrite',s=>s.put({userID:state.userID,fingerprint:live.fingerprint,
   wrapKey,expires:Date.now()+12*60*60*1000},id));
  sessionStorage.setItem(RESUME_SLOT,JSON.stringify({id,nonce:b64encode(nonce),ciphertext:b64encode(new Uint8Array(ciphertext))}));
  return true;
 }catch{return false;}
}
export async function restoreReloadSession() {
 if(state.userID&&state.rsaPrivateKey&&state.rsaSigningKey)return true;
 try {
  const saved=JSON.parse(sessionStorage.getItem(RESUME_SLOT)||'null');if(!saved?.id)return false;const id=saved.id;
  const [rec,live]=await Promise.all([resumeStore('readonly',s=>s.get(id)),jsonFetch('/api/session-context')]);
  if(!rec||rec.expires<Date.now()||rec.userID!==live.username||rec.fingerprint!==live.fingerprint||
   !rec.wrapKey||rec.wrapKey.extractable){await forgetReloadSession();return false;}
  const plain=new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:b64decode(saved.nonce),additionalData:utf8(live.fingerprint)},rec.wrapKey,b64decode(saved.ciphertext)));
  try {
   const payload=JSON.parse(new TextDecoder().decode(plain));
   if(payload.userID!==live.username)throw new Error('Session identity mismatch');
   return await SecureAuth.importSession(payload);
  }finally{plain.fill(0);}
 }catch{await forgetReloadSession();return false;}
}

export async function forgetUnlockedSession(){
 await forgetReloadSession();
 zeroise(state.sessionKeyRaw,state.rsaPrivateKeyPkcs8,state.rsaSigningKeyPkcs8,state.pendingExportKey);
 for(const key of Object.values(state.masterkeyCache))key?.fill?.(0);
 state.masterkeyCache={};state.sessionKeyRaw=null;state.sessionId=null;state.userID=null;
 state.rsaPrivateKey=null;state.rsaSigningKey=null;state.rsaPublicKey=null;
 state.rsaPrivateKeyPkcs8=null;state.rsaSigningKeyPkcs8=null;state.pendingExportKey=null;state.reauthToken=null;
 pendingExportKeyCryptoKey=null;
}

// Module-scope, non-exported slot for the non-extractable HKDF CryptoKey
// derived from the OPAQUE export key during a TOTP-pending login. This is
// deliberately NOT on `state`, so it is not reachable via `window.SecureAuth`
// or via any exported accessor. The raw export-key bytes are zeroised
// immediately after import.
let pendingExportKeyCryptoKey = null;

// ===========================================================================
// Primitive helpers (exported for downstream applications)
// ===========================================================================

// hkdfSha256BytesFromCryptoKey uses the WebCrypto HKDF primitive to derive
// `length` bytes from a non-extractable HKDF CryptoKey. This is what lets us
// avoid ever holding the raw export-key bytes longer than necessary.
async function hkdfSha256BytesFromCryptoKey(cryptoKey, salt, info, length) {
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt, info },
    cryptoKey,
    length * 8,
  );
  return new Uint8Array(bits);
}

// loadAndImportPrivateKeys imports the RSA-OAEP + RSA-PSS private keys. The
// caller passes a `derive(salt, info, length) -> Promise<Uint8Array>` function
// so this works both from a raw export key and from a non-extractable HKDF
// CryptoKey.
async function loadAndImportPrivateKeys(deriveFn) {
  const blob = await jsonFetch("/api/privatekey");

  const salt = b64decode(blob.private_key_salt);
  const nonce = b64decode(blob.private_key_nonce);
  const ciphertext = b64decode(blob.encrypted_rsa_private_key);
  const info = utf8(blob.private_key_kdf_info || "SecureAuth RSA private key");
  const kPriv = await deriveFn(salt, info, 32);
  const plaintextPriv = xchacha20poly1305(kPriv, nonce).decrypt(ciphertext);

  state.rsaPrivateKeyPkcs8 = new Uint8Array(plaintextPriv);
  state.rsaPrivateKey = await crypto.subtle.importKey(
    "pkcs8",
    plaintextPriv,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["decrypt"],
  );

  let kSign = null,
    sPlain = null;
  if (blob.encrypted_rsa_signing_private_key) {
    const sSalt = b64decode(blob.signing_key_salt);
    const sNonce = b64decode(blob.signing_key_nonce);
    const sCt = b64decode(blob.encrypted_rsa_signing_private_key);
    const sInfo = utf8(
      blob.signing_key_kdf_info || "SecureAuth RSA signing private key",
    );
    kSign = await deriveFn(sSalt, sInfo, 32);
    sPlain = xchacha20poly1305(kSign, sNonce).decrypt(sCt);

    state.rsaSigningKeyPkcs8 = new Uint8Array(sPlain);
    state.rsaSigningKey = await crypto.subtle.importKey(
      "pkcs8",
      sPlain,
      { name: "RSA-PSS", hash: "SHA-256" },
      false,
      ["sign"],
    );
  }

  if(!state.rsaSigningKey)throw new Error('Account signing key is missing. Both RSA key pairs are required.');
  await saveReloadSession();
  try {
    const users = await jsonFetch("/api/user-directory");
    const me = (users.users || []).find((u) => u.username === state.userID);
    if (me) {
      state.rsaPublicKey = await crypto.subtle.importKey(
        "spki",
        b64decode(me.rsa_public_key),
        { name: "RSA-OAEP", hash: "SHA-256" },
        true,
        ["encrypt"],
      );
    }
  } catch {
    /* user.read may not be granted */
  }

  zeroise(kPriv, plaintextPriv, kSign, sPlain);
}

// completePendingTotpLogin uses the non-extractable HKDF CryptoKey that was
// stashed during login() to derive the per-user RSA decryption keys and
// import them as CryptoKeys. Never stores the raw export-key bytes.
async function completePendingTotpLogin() {
  const cryptoKey = pendingExportKeyCryptoKey;
  if (!cryptoKey) return;
  pendingExportKeyCryptoKey = null;
  await loadAndImportPrivateKeys((salt, info, length) =>
    hkdfSha256BytesFromCryptoKey(cryptoKey, salt, info, length),
  );
}

export function assertSecureContext() {
  if (typeof window !== "undefined" && !window.isSecureContext) {
    throw new Error("SecureAuth requires a secure context (HTTPS).");
  }
  if (typeof crypto === "undefined" || !crypto.getRandomValues) {
    throw new Error("SecureAuth requires crypto.getRandomValues.");
  }
}

export function randomBytes(n) {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return b;
}

export function concat(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function b64encode(x) {
  let bytes;
  if (x instanceof Uint8Array) {
    bytes = x;
  } else if (x instanceof ArrayBuffer) {
    bytes = new Uint8Array(x);
  } else if (ArrayBuffer.isView(x)) {
    bytes = new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
  } else if (Array.isArray(x)) {
    bytes = Uint8Array.from(x);
  } else if (typeof x === "string") {
    bytes = new TextEncoder().encode(x);
  } else if (x && typeof x.length === "number") {
    bytes = Uint8Array.from(x);
  } else {
    throw new TypeError(
      "b64encode: expected bytes-like input, got " +
        Object.prototype.toString.call(x),
    );
  }

  let s = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(s);
}

export function b64decode(x) {
  if (x instanceof Uint8Array) return x;
  if (x instanceof ArrayBuffer) return new Uint8Array(x);
  if (ArrayBuffer.isView(x)) {
    return new Uint8Array(x.buffer, x.byteOffset, x.byteLength);
  }
  if (typeof x !== "string") {
    throw new TypeError("b64decode: expected base64 string");
  }
  const bin = atob(x);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function zeroise(...arrays) {
  for (const a of arrays) if (a && a.fill) a.fill(0);
}

export function utf8(s) {
  return new TextEncoder().encode(s);
}

export function getCsrfToken() {
  if (typeof document === "undefined") return null;
  const m = document.cookie.match(/(?:^|;\s*)secureauth_csrf=([^;]*)/);
  return m ? decodeURIComponent(m[1]) : null;
}

export function hkdfSha256(ikm, salt, info, length) {
  return hkdf(sha256, ikm, salt, info, length);
}

export async function hmacSha256(keyBytes, msgBytes) {
  const key = await crypto.subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, msgBytes));
}

// All key-bearing requests are contextualized at the transport boundary.
// IDs are allocated before encryption publication, never inferred afterwards.
export async function signKeyEnvelope(authId,userId,role,version,wrappedKey,host=new URL(import.meta.url).host){
 if(!authId||!userId||!['member','admin','authorization'].includes(role)||!Number.isSafeInteger(version)||version<1||version>2147483647)throw new Error('SecureAuth: invalid key context');
 const signatureContext=JSON.stringify(['sealspace-key-v3',host.toLowerCase(),authId,userId,role,version,wrappedKey]);
 const signature=await rsaSignWrapped(utf8(signatureContext),state.rsaSigningKey);
 return {signatureContext,adminSignature:b64encode(signature),keyVersion:version};
}
export async function prepareResourceRequest(path,body,host=new URL(import.meta.url).host){
 if(!body||typeof body!=='object')return body;
 const b=structuredClone(body),route=new URL(path,'https://'+host).pathname;
 const allocate=async(object,kind)=>{const reserved=await jsonFetch('/api/workspaces/resource-ids',{kind,id:object.id||''});object.id=reserved.id;return object.id;};
 const sign=async(entry,auth,user=entry.user_id,role=entry.role,version=entry.key_version||1)=>{
  if(!entry?.wrapped_key)return;
  const signed=await signKeyEnvelope(auth,user,role,version,entry.wrapped_key,host);
  entry.admin_signature=signed.adminSignature;entry.signature_context=signed.signatureContext;entry.key_version=version;
 };
 const list=async(entries,prefix,version=1)=>{for(const e of entries||[])await sign(e,prefix+'-'+e.role,e.user_id,e.role,version);};
 if(route==='/api/sharekeys'){
  const user=b.userId||state.userID,role=b.authorizationId.endsWith('-admin')?'admin':b.authorizationId.endsWith('-member')?'member':'authorization';
  Object.assign(b,await signKeyEnvelope(b.authorizationId,user,role,b.keyVersion||1,b.wrappedKey,host));return b;
 }
 if(Array.isArray(b.wrappedKeys)){
  for(const entry of b.wrappedKeys){const role=entry.authorizationId.endsWith('-admin')?'admin':entry.authorizationId.endsWith('-member')?'member':'authorization';Object.assign(entry,await signKeyEnvelope(entry.authorizationId,state.userID,role,entry.keyVersion||1,entry.wrappedKey,host));}
  return b;
 }
 let match;
 if(route==='/api/workspaces/clients'){if(b.wrapped_keys)await list(b.wrapped_keys,'auth-client-'+await allocate(b,'client'));}
 else if((match=route.match(/^\/api\/workspaces\/clients\/([^/]+)\/fiches$/))){if(b.wrapped_keys)await list(b.wrapped_keys,'auth-fiche-'+await allocate(b,'fiche'));}
 else if(route==='/api/workspaces/import/clients'||route==='/api/workspaces/clients/import'){
  for(const sheet of b.sheets||[]){await list(sheet.wrapped_keys,'auth-client-'+await allocate(sheet,'client'));if(sheet.initial_fiche)await list(sheet.initial_fiche.wrapped_keys,'auth-fiche-'+await allocate(sheet.initial_fiche,'fiche'));}
 }
 else if((match=route.match(/^\/api\/workspaces\/clients\/([^/]+)\/import\/fiches$/))){for(const sheet of b.sheets||[])await list(sheet.wrapped_keys,'auth-fiche-'+await allocate(sheet,'fiche'));}
 else if((match=route.match(/^\/api\/workspaces\/(clients|fiches)\/([^/]+)\/share$/))){await sign(b,'auth-'+(match[1]==='clients'?'client':'fiche')+'-'+decodeURIComponent(match[2])+'-'+b.role);}
 else if((match=route.match(/^\/api\/workspaces\/clients\/([^/]+)\/share-with-fiches$/))){
  const client={user_id:b.user_id,role:b.role,wrapped_key:b.client_wrapped_key};await sign(client,'auth-client-'+decodeURIComponent(match[1])+'-'+b.role);b.client_admin_signature=client.admin_signature;b.client_signature_context=client.signature_context;
  for(const fiche of b.fiches||[])await sign(fiche,'auth-fiche-'+fiche.id+'-'+(fiche.role||'member'),b.user_id,fiche.role||'member');
 }
 else if(route==='/api/drive/drives'){if(b.wrapped_keys)await list(b.wrapped_keys,'auth-drive-'+await allocate(b,'drive'));}
 else if((match=route.match(/^\/api\/drive\/drives\/([^/]+)\/(my-key|personal-bootstrap-key|share)$/))){
  const drive=decodeURIComponent(match[1]);
  if(match[2]!=='share')await list(b.wrapped_keys,'auth-drive-'+drive);
  else{const meta=await jsonFetch('/api/drive/drives/'+encodeURIComponent(drive)+'/crypto');await sign(b,'auth-drive-'+drive+'-'+b.role,b.user_id,b.role,meta.epoch);}
 }
 else if(route==='/api/chat/conversations'){if(b.wrapped_keys)await list(b.wrapped_keys,'auth-conv-'+await allocate(b,'conv'));}
 else if((match=route.match(/^\/api\/chat\/contacts\/([^/]+)\/accept$/))){if(b.conv_wrapped_keys){b.conv_id=await allocate({id:b.conv_id},'conv');await list(b.conv_wrapped_keys,'auth-conv-'+b.conv_id);}}
 else if((match=route.match(/^\/api\/chat\/conversations\/([^/]+)\/(members|attach)$/))){
  const conv=decodeURIComponent(match[1]);await list(b.add,'auth-conv-'+conv);await list(b.wrapped_keys,'auth-conv-'+conv);
  if(b.wrapped_key)await sign(b,'auth-conv-'+conv+'-member',state.userID,'member');
 }
 else if((match=route.match(/^\/api\/chat\/calls\/([^/]+)\/(transfer|merge|invite)$/))){
  const info=await jsonFetch('/api/chat/calls/'+match[1]+'/key-context');
  if(match[2]==='invite')await sign(b,info.guest_authorization,b.target_user_id,'member');
  else await list(b.wrapped_keys,'auth-conv-'+(b.target_conv_id||info.conv_id));
 }
 else if(route.startsWith('/api/mail/')){
  let mailbox;
  const known=route.match(/\/mailboxes\/([^/]+)\/(my-key|members)$/);
  if(known)mailbox=decodeURIComponent(known[1]);
  else if(b.wrapped_keys)mailbox=await allocate(b,'mailbox');
  if(mailbox)await list(b.wrapped_keys,'auth-mailbox-'+mailbox);
 }
 return b;
}

export async function jsonFetch(path, body) {
  const headers = {};
  const csrf = getCsrfToken();
  const isJSON = body !== undefined;
  if (isJSON) headers["Content-Type"] = "application/json";
  if (csrf && (body === undefined || body.__csrf !== false)) {
    headers["X-CSRF-Token"] = csrf;
  }
  const method = (body && body.__method) || (isJSON ? "POST" : "GET");
  const opts = { method, credentials: "same-origin", headers };
  if (isJSON) {
    const copy = await prepareResourceRequest(path,body);
    delete copy.__csrf;
    delete copy.__method;
    delete copy.__bootstrap;
    opts.body = JSON.stringify(copy);
  }
  const res = await fetch(path, opts);
  if (!res.ok) {
    const text = await res.text().catch(() => "");
    let data;try{data=JSON.parse(text);}catch{}
    if([401,403].includes(res.status) && ["session_invalid","session_expired"].includes(data?.error)) document.dispatchEvent(new CustomEvent("session-expired"));
    const e=new Error(data?.message || `SecureAuth: ${path} -> ${res.status} ${text}`);e.status=res.status;e.body=data;throw e;
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res.text();
}

// ===========================================================================
// OPAQUE wrappers
// ===========================================================================

function newOpaqueState() {
  return createClientState({ context: OPAQUE_CONTEXT });
}

function requiredServerId() {
  if (typeof state.serverId !== "string" || !state.serverId.length) {
    throw new Error("SecureAuth: server identity is unavailable");
  }
  return state.serverId;
}

function opaqueStartReg(clientState, password) {
  return opaqueStartRegistration(clientState, utf8(password));
}

function opaqueFinishReg(
  clientState,
  registrationResponseBytes,
  username,
  ksfSalt,
) {
  const { record, exportKey } = opaqueFinishRegistration(
    clientState,
    registrationResponseBytes,
    utf8(username),
    utf8(requiredServerId()),
    { ksfSalt, ksfParams: KSF_PARAMS, ksfLength: KSF_LENGTH },
  );
  const registrationRecord = concat(
    record.clientPublicKey,
    record.maskingKey,
    record.envelope,
  );
  return { registrationRecord, exportKey };
}

function opaqueStartLog(clientState, password) {
  return opaqueStartLogin(clientState, utf8(password));
}

async function opaqueFinishLog(
  loginResponseBytes,
  clientState,
  username,
  ksfSalt,
) {
  const encoder = new TextEncoder();
  return await opaqueFinishLogin({
    state: clientState,
    serverResponseMessage: loginResponseBytes,
    serverIdentity: encoder.encode(requiredServerId()),
    clientIdentity: encoder.encode(username),
    context: OPAQUE_CONTEXT,
    options: { ksfSalt, ksfParams: KSF_PARAMS, ksfLength: KSF_LENGTH },
  });
}

// ===========================================================================
// RSA helpers
// ===========================================================================

export async function rsaWrapMasterkey(masterkeyBytes, rsaPublicKeyDer) {
  const pubKey = await crypto.subtle.importKey(
    "spki",
    rsaPublicKeyDer,
    { name: "RSA-OAEP", hash: "SHA-256" },
    false,
    ["encrypt"],
  );
  return new Uint8Array(
    await crypto.subtle.encrypt({ name: "RSA-OAEP" }, pubKey, masterkeyBytes),
  );
}

export async function rsaUnwrapMasterkey(wrappedBytes, rsaPrivateKey) {
  if (!rsaPrivateKey) {
    throw new Error("SecureAuth: no RSA private key provided");
  }
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "RSA-OAEP" },
      rsaPrivateKey,
      wrappedBytes,
    ),
  );
}

export async function rsaSignWrapped(wrappedBytes, rsaSigningKey) {
  if (!rsaSigningKey) {
    throw new Error("SecureAuth: no RSA signing key provided");
  }
  return new Uint8Array(
    await crypto.subtle.sign(
      { name: "RSA-PSS", saltLength: 32 },
      rsaSigningKey,
      wrappedBytes,
    ),
  );
}

// ===========================================================================
// Masterkey resolution
// ===========================================================================

async function resolveMasterkey(authId) {
  if (state.masterkeyCache[authId]) return state.masterkeyCache[authId];
  const res = await jsonFetch("/api/get-wrapped-masterkey", {
    authorizationId: authId,
  });
  const wrapped = b64decode(res.wrappedKey);
  if(res.authorizationId!==authId || !res.adminSignature || !res.signerPublicKey)throw new Error("SecureAuth: enveloppe non verifiable.");
  if(res.signatureVersion!==3)throw new Error('SecureAuth: format de signature non pris en charge.');
  const ctx=JSON.parse(res.signatureContext),expectedHost=new URL(import.meta.url).host.toLowerCase();
  const expectedRole=authId.endsWith('-admin')?'admin':authId.endsWith('-member')?'member':'authorization';
  if(!Array.isArray(ctx)||ctx.length!==7||ctx[0]!=='sealspace-key-v3'||ctx[1]!==expectedHost||ctx[2]!==authId||ctx[3]!==state.userID||ctx[3]!==res.recipientId||ctx[4]!==expectedRole||ctx[5]!==res.keyVersion||ctx[6]!==res.wrappedKey)throw new Error('SecureAuth: contexte d enveloppe invalide.');
  const signed=utf8(res.signatureContext);
  const signingPub=await crypto.subtle.importKey("spki",b64decode(res.signerPublicKey),{name:"RSA-PSS",hash:"SHA-256"},false,["verify"]);
  if(!await crypto.subtle.verify({name:"RSA-PSS",saltLength:32},signingPub,b64decode(res.adminSignature),signed))throw new Error("SecureAuth: signature d enveloppe invalide.");
  const masterkey = await rsaUnwrapMasterkey(wrapped, state.rsaPrivateKey);
  state.masterkeyCache[authId] = masterkey;
  return masterkey;
}

async function ensureOwnRsaPublicKey() {
  if (state.rsaPublicKey) return state.rsaPublicKey;
  try {
    const users = await jsonFetch("/api/user-directory");
    const me = (users.users || []).find((u) => u.username === state.userID);
    if (me) {
      state.rsaPublicKey = await crypto.subtle.importKey(
        "spki",
        b64decode(me.rsa_public_key),
        { name: "RSA-OAEP", hash: "SHA-256" },
        true,
        ["encrypt"],
      );
    }
  } catch {
    /* user.read may not be granted */
  }
  if (!state.rsaPublicKey) {
    throw new Error(
      "SecureAuth: RSA public key unavailable - cannot wrap a masterkey. " +
        "Grant the `user.read` authorization to this account.",
    );
  }
  return state.rsaPublicKey;
}

// ===========================================================================
// Public SecureAuth client
// ===========================================================================

export const SecureAuth = {
  // -------------------------------------------------------------------------
  // init / bootstrap
  // -------------------------------------------------------------------------
  async init(_options = {}) {
    if (state.initPromise) return state.initPromise;
    state.initPromise = (async () => {
      assertSecureContext();

      const idRes = await jsonFetch("/api/server-id");
      if (typeof idRes.serverId !== "string" || !idRes.serverId.length) {
        throw new Error("SecureAuth: server identity is unavailable");
      }
      state.serverId = idRes.serverId;

      try {
        const res = await fetch("/api/tls-server-end-point", {
          credentials: "same-origin",
        });
        if (res.ok) {
          const ct = res.headers.get("content-type") || "";
          if (ct.includes("application/octet-stream")) {
            state.tlsEndPoint = new Uint8Array(await res.arrayBuffer());
          } else {
            const j = await res.json();
            if (j.tlsEndPoint) state.tlsEndPoint = b64decode(j.tlsEndPoint);
          }
        }
      } catch {
        state.tlsEndPoint = new Uint8Array(0);
      }

      if(!_options.skipBootstrap)await this._maybeBootstrap();
      return this;
    })();
    const attempt = state.initPromise;
    try {
      return await attempt;
    } catch (error) {
      if (state.initPromise === attempt) state.initPromise = null;
      throw error;
    }
  },

  async _maybeBootstrap() {
    let creds;
    try {
      const res = await fetch("/api/bootstrap/credentials", {
        credentials: "same-origin",
      });
      if (!res.ok) return;
      creds = await res.json();
    } catch {
      return;
    }
    if (!creds.available) return;
    const bUser = creds.username;
    const bPass = creds.password;
    if (!bUser || !bPass) return;
    if (creds.bootstrapToken) state.bootstrapToken = creds.bootstrapToken;

    try {
      await fetch("/logout", {
        method: "POST",
        credentials: "same-origin",
      });
    } catch {}

    console.info("secureauth: performing first-admin bootstrap...");
    state.bootstrapInProgress = true;
    try {
      await this.createUser(bUser, bPass, "SuperAdmin");

      const loginRes = await this.login(bUser, bPass);
      if (loginRes && loginRes.totpRequired) {
        throw new Error(
          "SecureAuth: bootstrap login is TOTP-pending but bootstrap " +
            "cannot complete TOTP setup interactively. The server's " +
            "finishLogin2 should have exempted the bootstrap admin " +
            "from the TOTP gate while the bootstrap record is " +
            "unconsumed; verify code.",
        );
      }

      await this.completeInitialKeys();
      console.info("secureauth: first-admin bootstrap complete.");
    } finally {
      state.bootstrapInProgress = false;
    }
  },

  async completeInitialKeys(){
    await this._ensureInit();
      const pendingRes = await fetch("/api/bootstrap/masterkeys-pending", {
        credentials: "same-origin",
        headers: { "X-CSRF-Token": getCsrfToken() || "" },
      });
      if(pendingRes.status===410)return;
      if (!pendingRes.ok) {
        throw new Error("SecureAuth: bootstrap masterkeys-pending failed");
      }
      const { masterkeys } = await pendingRes.json();

      const spkiDer = await this.ownRsaPublicKeyDer();
      const wrappedKeys = [];
      const signKey = state.rsaSigningKey;
      if (!signKey) {
        throw new Error(
          "SecureAuth: bootstrap is missing the RSA signing key - " +
            "login did not load the per-user key material.",
        );
      }
      for (const [authId, mkB64] of Object.entries(masterkeys || {})) {
        const masterkey = b64decode(mkB64);
        const wrapped = await rsaWrapMasterkey(masterkey, spkiDer);
        const sig = await rsaSignWrapped(wrapped, signKey);
        wrappedKeys.push({
          authorizationId: authId,
          wrappedKey: b64encode(wrapped),
          adminSignature: b64encode(sig),
          keyVersion: 1,
        });
        zeroise(masterkey);
      }

      const commitRes = await fetch("/api/bootstrap/first-user", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": getCsrfToken() || "",
        },
        body: JSON.stringify(await prepareResourceRequest("/api/bootstrap/first-user",{wrappedKeys})),
      });
      if (!commitRes.ok) {
        const t = await commitRes.text().catch(() => "");
        throw new Error("SecureAuth: bootstrap/first-user failed: " + t);
      }
  },

  async _ensureInit() {
    if (state.bootstrapInProgress) return;
    if (state.initPromise) {
      await state.initPromise;
      return;
    }
    await this.init();
  },

  // -------------------------------------------------------------------------
  // login
  // -------------------------------------------------------------------------
  async login(username, password) {
    await forgetUnlockedSession();
    assertSecureContext();
    await this._ensureInit();

    const clientState = newOpaqueState();
    const ke1 = opaqueStartLog(clientState, password);

    const initRes = await jsonFetch("/api/login/init", {
      username,
      ke1: b64encode(ke1),
    });
    const { loginAttemptId, ke2, ksfSalt } = initRes;
    const ke2Bytes = b64decode(ke2);
    const ksfSaltBytes = b64decode(ksfSalt);

    const { finishLoginRequest, sessionKey, exportKey } = await opaqueFinishLog(
      ke2Bytes,
      clientState,
      username,
      ksfSaltBytes,
    );

    const transcriptHash = sha256(concat(ke1, ke2Bytes));

    const clientEphPriv = randomBytes(32);
    const clientEphPub = x25519.getPublicKey(clientEphPriv);

    const macKey = hkdfSha256(
      sessionKey,
      HKDF_SALT,
      utf8("SecureAuth client MAC"),
      32,
    );
    const clientMAC = await hmacSha256(macKey, clientEphPub);

    const step2 = await jsonFetch("/api/login2", {
      loginAttemptId,
      ke3: b64encode(finishLoginRequest),
      clientEphemeral: b64encode(clientEphPub),
      clientMAC: b64encode(clientMAC),
    });

    const serverEphPub = b64decode(step2.serverEphemeralPublicKey);
    const shared = x25519.getSharedSecret(clientEphPriv, serverEphPub);

    const tlsEndPoint =
      state.tlsEndPoint && state.tlsEndPoint.length > 0
        ? state.tlsEndPoint
        : new Uint8Array(0);

    const sessionKeyBytes = hkdfSha256(
      concat(shared, sessionKey, transcriptHash, tlsEndPoint),
      HKDF_SALT,
      utf8("SecureAuth session key"),
      32,
    );

    state.sessionKeyRaw = sessionKeyBytes;
    state.sessionId = step2.sessionId;
    state.userID = username;

    if (step2.totpRequired) {
      // Import the export key as a *non-extractable* HKDF CryptoKey, then
      // zeroise the raw bytes. The CryptoKey can be used with WebCrypto's
      // HKDF to derive the per-user RSA decryption key after TOTP completes,
      // but its raw bytes cannot be exfiltrated by JS.
      try {
        pendingExportKeyCryptoKey = await crypto.subtle.importKey(
          "raw",
          exportKey,
          { name: "HKDF" },
          false,
          ["deriveBits", "deriveKey"],
        );
      } finally {
        zeroise(exportKey, sessionKey, clientEphPriv, macKey);
      }
      return {
        sessionId: state.sessionId,
        totpRequired: true,
        totpConfigured: !!step2.totpConfigured,
      };
    }

    // Normal login: derive the RSA decryption key directly from the raw
    // export key, then zeroise everything.
    try{await loadAndImportPrivateKeys((salt,info,length)=>Promise.resolve(hkdfSha256(exportKey,salt,info,length)));}
    catch(error){await forgetUnlockedSession();throw error;}
    finally{zeroise(exportKey,sessionKey,clientEphPriv,macKey);}

    return {
      sessionId: state.sessionId,
      totpRequired: false,
      totpConfigured: !!step2.totpConfigured,
    };
  },

  // -------------------------------------------------------------------------
  // reauth
  //
  // Completes a second OPAQUE handshake against /api/reauth/* to obtain a
  // short-lived, single-use token that gates credential-changing operations
  // on /api/updateuser. Callers who already have a recent reauth token can
  // skip this step.
  // -------------------------------------------------------------------------
  async reauthenticate(password) {
    assertSecureContext();
    await this._ensureInit();

    const clientState = newOpaqueState();
    const ke1 = opaqueStartLog(clientState, password);

    const initRes = await jsonFetch("/api/reauth/init", {
      ke1: b64encode(ke1),
    });
    const { loginAttemptId, ke2, ksfSalt } = initRes;
    const ke2Bytes = b64decode(ke2);
    const ksfSaltBytes = b64decode(ksfSalt);

    const { finishLoginRequest, sessionKey } = await opaqueFinishLog(
      ke2Bytes,
      clientState,
      state.userID,
      ksfSaltBytes,
    );

    const transcriptHash = sha256(concat(ke1, ke2Bytes));
    const clientEphPriv = randomBytes(32);
    const clientEphPub = x25519.getPublicKey(clientEphPriv);

    const macKey = hkdfSha256(
      sessionKey,
      HKDF_SALT,
      utf8("SecureAuth client MAC"),
      32,
    );
    const clientMAC = await hmacSha256(macKey, clientEphPub);

    const step2 = await jsonFetch("/api/reauth/finish", {
      loginAttemptId,
      ke3: b64encode(finishLoginRequest),
      clientEphemeral: b64encode(clientEphPub),
      clientMAC: b64encode(clientMAC),
    });

    zeroise(sessionKey, clientEphPriv, macKey);

    if (!step2.reauthToken) {
      throw new Error("SecureAuth: reauth token missing from response");
    }
    state.reauthToken = step2.reauthToken;
    return step2.reauthToken;
  },

  // -------------------------------------------------------------------------
  // logout
  // -------------------------------------------------------------------------
  async logout() {
    try {
      await jsonFetch("/logout", { __csrf: false });
    } finally {
      // Clear the init promise so the next login re-fetches server state
      // and re-runs the bootstrap check. Needed for long-running SPAs that
      // may see a bootstrap appear mid-session.
      state.initPromise = null;
      state.serverId = null;
      state.tlsEndPoint = null;

      // Drop the pending non-extractable HKDF key (if any).
      pendingExportKeyCryptoKey = null;

      zeroise(state.pendingExportKey);
      state.pendingExportKey = null;
      await forgetReloadSession();
      zeroise(state.sessionKeyRaw);
      zeroise(state.rsaPrivateKeyPkcs8, state.rsaSigningKeyPkcs8);
      state.sessionKeyRaw = null;
      state.sessionId = null;
      state.rsaPrivateKey = null;
      state.rsaSigningKey = null;
      state.rsaPublicKey = null;
      state.rsaPrivateKeyPkcs8 = null;
      state.rsaSigningKeyPkcs8 = null;
      state.userID = null;
      state.reauthToken = null;
      for (const k of Object.keys(state.masterkeyCache)) {
        if (state.masterkeyCache[k]?.fill) state.masterkeyCache[k].fill(0);
        delete state.masterkeyCache[k];
      }
    }
  },

  // -------------------------------------------------------------------------
  // createUser
  // -------------------------------------------------------------------------
  async createUser(username, password, role) {
    assertSecureContext();
    await this._ensureInit();

    const clientState = newOpaqueState();
    const registrationRequest = opaqueStartReg(clientState, password);

    const initRes = await jsonFetch("/api/register/init", {
      username,
      registrationRequest: b64encode(registrationRequest),
    });
    const { registrationResponse, pendingRegId } = initRes;

    const ksfSalt = randomBytes(KSF_SALT_LENGTH);
    const { registrationRecord, exportKey } = opaqueFinishReg(
      clientState,
      b64decode(registrationResponse),
      username,
      ksfSalt,
    );

    const keyPair = await crypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["encrypt", "decrypt"],
    );
    const pubDer = new Uint8Array(
      await crypto.subtle.exportKey("spki", keyPair.publicKey),
    );
    const privPkcs8 = new Uint8Array(
      await crypto.subtle.exportKey("pkcs8", keyPair.privateKey),
    );

    const salt = randomBytes(32);
    const info = utf8("SecureAuth RSA private key");
    const kPriv = hkdfSha256(exportKey, salt, info, 32);
    const nonce = randomBytes(24);
    const encPriv = xchacha20poly1305(kPriv, nonce).encrypt(privPkcs8);

    const signKeyPair = await crypto.subtle.generateKey(
      {
        name: "RSA-PSS",
        modulusLength: 3072,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const signPubDer = new Uint8Array(
      await crypto.subtle.exportKey("spki", signKeyPair.publicKey),
    );
    const signPrivPkcs8 = new Uint8Array(
      await crypto.subtle.exportKey("pkcs8", signKeyPair.privateKey),
    );

    const signSalt = randomBytes(32);
    const signInfo = utf8("SecureAuth RSA signing private key");
    const kSign = hkdfSha256(exportKey, signSalt, signInfo, 32);
    const signNonce = randomBytes(24);
    const encSignPriv = xchacha20poly1305(kSign, signNonce).encrypt(
      signPrivPkcs8,
    );

    const body = {
      username,
      role,
      pendingRegId,
      registration_record: b64encode(registrationRecord),
      rsa_public_key: b64encode(pubDer),
      encrypted_rsa_private_key: b64encode(encPriv),
      private_key_nonce: b64encode(nonce),
      private_key_salt: b64encode(salt),
      private_key_kdf_info: "SecureAuth RSA private key",
      rsa_signing_public_key: b64encode(signPubDer),
      encrypted_rsa_signing_private_key: b64encode(encSignPriv),
      signing_key_nonce: b64encode(signNonce),
      signing_key_salt: b64encode(signSalt),
      signing_key_kdf_info: "SecureAuth RSA signing private key",
      ksf_salt: b64encode(ksfSalt),
    };

    const headers = { "Content-Type": "application/json" };
    if (state.bootstrapToken) {
      headers["X-Bootstrap-Token"] = state.bootstrapToken;
    }
    const csrf = getCsrfToken();
    if (csrf) headers["X-CSRF-Token"] = csrf;

    const res = await fetch("/api/createuser", {
      method: "POST",
      credentials: "same-origin",
      headers,
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new Error(`SecureAuth: createuser -> ${res.status} ${text}`);
    }

    zeroise(exportKey, kPriv, kSign, privPkcs8, signPrivPkcs8);
    return { username, rsa_public_key: b64encode(pubDer) };
  },

  // -------------------------------------------------------------------------
  // users
  // -------------------------------------------------------------------------
  async deleteUser(userId,opts={}){
    const token=opts.reauthPassword?await this.reauthenticate(opts.reauthPassword):state.reauthToken;
    if(!token)throw new Error('Re-authentication required');
    const res=await fetch('/api/deleteuser',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':getCsrfToken(),'X-Reauth-Token':token},body:JSON.stringify({userId})});
    state.reauthToken=null;if(!res.ok)throw new Error(await res.text());return res.json();
  },
  async getUsers() {
    return jsonFetch("/api/getusers", {});
  },
  async getUserDirectory() { return jsonFetch('/api/user-directory'); },

  // updateUser - changes roles and/or credentials.
  //
  // When `changes.password` is set the caller MUST also supply either a
  // cached reauth token (via a prior `reauthenticate`) or `opts.reauthPassword`
  // so the server's X-Reauth-Token gate can be satisfied. This is what stops
  // an Admin from silently resetting a SuperAdmin's OPAQUE credentials.
  async updateUser(userId, changes, opts = {}) {
    const body = { userId, ...changes };
    let reauthToken = state.reauthToken;

    const credentialChange = !!changes.password;
    const roleChange =
      (Array.isArray(changes.newRoles) && changes.newRoles.length > 0) ||
      !!changes.newRole;
    const needsReauth = credentialChange || roleChange;

    if (credentialChange) {
      const clientState = newOpaqueState();
      const registrationRequest = opaqueStartReg(clientState, changes.password);

      const initRes = await jsonFetch("/api/register/init", {
        username: userId,
        registrationRequest: b64encode(registrationRequest),
      });
      const { registrationResponse, pendingRegId } = initRes;

      const ksfSalt = randomBytes(KSF_SALT_LENGTH);
      const { registrationRecord, exportKey } = opaqueFinishReg(
        clientState,
        b64decode(registrationResponse),
        userId,
        ksfSalt,
      );

      if (!state.rsaPrivateKeyPkcs8) {
        throw new Error(
          "SecureAuth: cannot re-encrypt RSA private key - PKCS#8 bytes unavailable",
        );
      }

      const salt = randomBytes(32);
      const info = utf8("SecureAuth RSA private key");
      const kPriv = hkdfSha256(exportKey, salt, info, 32);
      const nonce = randomBytes(24);
      const encPriv = xchacha20poly1305(kPriv, nonce).encrypt(
        state.rsaPrivateKeyPkcs8,
      );

      let encSignPriv = null,
        signNonce = null,
        signSalt = null;
      if (state.rsaSigningKeyPkcs8) {
        const sSalt = randomBytes(32);
        const sInfo = utf8("SecureAuth RSA signing private key");
        const kSign = hkdfSha256(exportKey, sSalt, sInfo, 32);
        const sNonce = randomBytes(24);
        encSignPriv = xchacha20poly1305(kSign, sNonce).encrypt(
          state.rsaSigningKeyPkcs8,
        );
        signNonce = sNonce;
        signSalt = sSalt;
        zeroise(kSign);
      }

      body.pendingRegId = pendingRegId;
      body.registration_record = b64encode(registrationRecord);
      body.encrypted_rsa_private_key = b64encode(encPriv);
      body.private_key_nonce = b64encode(nonce);
      body.private_key_salt = b64encode(salt);
      body.private_key_kdf_info = "SecureAuth RSA private key";
      body.ksf_salt = b64encode(ksfSalt);
      if (encSignPriv) {
        body.encrypted_rsa_signing_private_key = b64encode(encSignPriv);
        body.signing_key_nonce = b64encode(signNonce);
        body.signing_key_salt = b64encode(signSalt);
        body.signing_key_kdf_info = "SecureAuth RSA signing private key";
      }
      delete body.password;
      zeroise(exportKey, kPriv);
    }

    if (needsReauth && !reauthToken) {
      if (opts.reauthPassword) {
        reauthToken = await this.reauthenticate(opts.reauthPassword);
      }
    }
    if (needsReauth && !reauthToken) {
      throw new Error(
        "SecureAuth: re-authentication required to change credentials or roles. " +
          "Call SecureAuth.reauthenticate(password) first, or pass " +
          "{ reauthPassword } to updateUser().",
      );
    }

    const headers = { "Content-Type": "application/json" };
    const csrf = getCsrfToken();
    if (csrf) headers["X-CSRF-Token"] = csrf;
    if (reauthToken) headers["X-Reauth-Token"] = reauthToken;

    const res = await fetch("/api/updateuser", {
      method: "POST",
      credentials: "same-origin",
      headers,
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new Error(`SecureAuth: updateuser -> ${res.status} ${text}`);
    }
    state.reauthToken = null;
    return res.json();
  },

  // -------------------------------------------------------------------------
  // roles / authorizations
  // -------------------------------------------------------------------------
  async getRoles() {
    return jsonFetch("/api/getroles", {});
  },
  async addRole(roleData) {
    return jsonFetch("/api/addrole", roleData);
  },
  async updateRole(roleId, changes) {
    return jsonFetch("/api/updaterole", { roleId, ...changes });
  },
  async deleteRole(roleId) {
    return jsonFetch("/api/deleterole", { roleId });
  },

  async getAuthorizations() {
    return jsonFetch("/api/getauthorizations", {});
  },
  async addAuthorization(authData) {
    const res = await jsonFetch("/api/addauthorization", authData);
    const authId = res.id;
    const masterkey = randomBytes(32);
    try {
      const spkiDer = await this.ownRsaPublicKeyDer();
      const wrapped = await rsaWrapMasterkey(masterkey, spkiDer);
      const sig = await rsaSignWrapped(wrapped, state.rsaSigningKey);
      await jsonFetch("/api/sharekeys", {
        authorizationId: authId,
        wrappedKey: b64encode(wrapped),
        adminSignature: b64encode(sig),
        keyVersion: 1,
      });
    } finally {
      zeroise(masterkey);
    }
    return res;
  },
  async updateAuthorization(authId, changes) {
    return jsonFetch("/api/updateauthorization", { authId, ...changes });
  },
  async deleteAuthorization(authId) {
    return jsonFetch("/api/deleteauthorization", { authId });
  },

  async shareAuthorizationMasterkey(authId, targetUsername) {
    const masterkey = await resolveMasterkey(authId);
    const targetPubDer = await this.userRsaPublicKeyDer(targetUsername);
    const wrapped = await rsaWrapMasterkey(masterkey, targetPubDer);
    const sig = await rsaSignWrapped(wrapped, state.rsaSigningKey);
    await jsonFetch("/api/sharekeys", {
      userId: targetUsername,
      authorizationId: authId,
      wrappedKey: b64encode(wrapped),
      adminSignature: b64encode(sig),
      keyVersion: 1,
    });
  },

  async bootstrapAuthorizationKeys(authId) {
    const masterkey = await resolveMasterkey(authId);
    const users = await this.getUsers();
    for (const u of users.users || []) {
      if (u.username === state.userID) continue;
      try {
        const targetPubDer = b64decode(u.rsa_public_key);
        const wrapped = await rsaWrapMasterkey(masterkey, targetPubDer);
        const sig = await rsaSignWrapped(wrapped, state.rsaSigningKey);
        await jsonFetch("/api/sharekeys", {
          userId: u.username,
          authorizationId: authId,
          wrappedKey: b64encode(wrapped),
          adminSignature: b64encode(sig),
          keyVersion: 1,
        });
      } catch {
        /* target user may not hold the authorization */
      }
    }
  },

  // -------------------------------------------------------------------------
  // encrypted data store
  // -------------------------------------------------------------------------
  async encryptAndStore(authId, plaintext, { label = "", id = "" } = {}) {
    const masterkey = await resolveMasterkey(authId);
    const nonce = randomBytes(24);
    const pt = typeof plaintext === "string" ? utf8(plaintext) : plaintext;
    const ct = xchacha20poly1305(masterkey, nonce).encrypt(pt);
    return jsonFetch("/api/data/put", {
      authorizationId: authId,
      id: id || undefined,
      keyVersion: 1,
      nonce: b64encode(nonce),
      ciphertext: b64encode(ct),
      label,
    });
  },
  async fetchAndDecrypt(recordId) {
    const rec = await jsonFetch("/api/data/get", { id: recordId });
    const masterkey = await resolveMasterkey(rec.authorizationId);
    const nonce = b64decode(rec.nonce);
    const ct = b64decode(rec.ciphertext);
    const pt = xchacha20poly1305(masterkey, nonce).decrypt(ct);
    return new TextDecoder().decode(pt);
  },
  async deleteData(recordId) {
    return jsonFetch("/api/data/delete", { id: recordId });
  },
  async listData(authId) {
    return jsonFetch("/api/data/list", { authorizationId: authId });
  },

  // -------------------------------------------------------------------------
  // Accessors for downstream applications
  // -------------------------------------------------------------------------
  currentUser() {
    return state.userID;
  },
  currentSessionId() {
    return state.sessionId;
  },
  currentRsaPrivateKey() {
    return state.rsaPrivateKey;
  },
  currentRsaSigningKey() {
    return state.rsaSigningKey;
  },
  currentRsaPublicKey() {
    return state.rsaPublicKey;
  },

  // -------------------------------------------------------------------------
  // Session handoff (pop-out windows)
  //
  // A pop-out window is a fresh renderer: same cookies, same partition, same
  // OS user, but its own JS heap. It has no way to re-derive the RSA keypair
  // because that derivation requires the OPAQUE export key, which is only
  // produced during a login handshake and is zeroised immediately after use.
  //
  // These two methods let the primary window serialise the minimum state a
  // sibling window needs to be usable, and let the sibling import it. They
  // are hidden behind the SENSITIVE proxy in the same way as getMasterkey
  // and currentRsaPrivateKey; only code that reads window.__saModule can
  // reach them.
  //
  // What is NOT exported:
  //   * masterkeyCache          - re-derivable on demand; omitting it keeps
  //                               the payload small and short-lived.
  //   * any CryptoKey object    - not serialisable; only the PKCS#8 bytes
  //                               are shipped, and the receiver re-imports
  //                               them with extractable=false.
  // -------------------------------------------------------------------------
  exportSession() {
    if (!state.userID) return null;
    if (!state.rsaPrivateKeyPkcs8) return null;
    return {
      userID: state.userID,
      sessionId: state.sessionId || null,
      sessionKeyRaw: state.sessionKeyRaw
        ? b64encode(state.sessionKeyRaw)
        : null,
      rsaPrivateKeyPkcs8: b64encode(state.rsaPrivateKeyPkcs8),
      rsaSigningKeyPkcs8: state.rsaSigningKeyPkcs8
        ? b64encode(state.rsaSigningKeyPkcs8)
        : null,
    };
  },

  async importSession(payload) {
    if (!payload || typeof payload !== "object") return false;
    if (typeof payload.userID !== "string" || payload.userID.length === 0)
      return false;
    if (typeof payload.rsaPrivateKeyPkcs8 !== "string" || typeof payload.rsaSigningKeyPkcs8 !== "string") return false;
    if (typeof payload.sessionId !== 'string' || !payload.sessionId) return false;
    try {
      const live=await jsonFetch('/api/session-context');
      const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',utf8('sealspace:resume:v1:'+payload.sessionId)));
      const fingerprint=[...digest].map(b=>b.toString(16).padStart(2,'0')).join('');
      if(live.username!==payload.userID||live.fingerprint!==fingerprint)return false;
    }catch{return false;}

    // Import into locals first: never half-replace the module's state.
    let newRsaKey, newRsaPkcs8;
    try {
      newRsaPkcs8 = b64decode(payload.rsaPrivateKeyPkcs8);
      newRsaKey = await crypto.subtle.importKey(
        "pkcs8",
        newRsaPkcs8,
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["decrypt"],
      );
    } catch (e) {
      return false;
    }

    let newSignKey = null,
      newSignPkcs8 = null;
    if (typeof payload.rsaSigningKeyPkcs8 === "string") {
      try {
        newSignPkcs8 = b64decode(payload.rsaSigningKeyPkcs8);
        newSignKey = await crypto.subtle.importKey(
          "pkcs8",
          newSignPkcs8,
          { name: "RSA-PSS", hash: "SHA-256" },
          false,
          ["sign"],
        );
      } catch {
        newSignPkcs8 = null;
        newSignKey = null;
      }
    }

    if (!newSignKey) { zeroise(newRsaPkcs8,newSignPkcs8); return false; }
    // Commit.
    zeroise(state.sessionKeyRaw);
    zeroise(state.rsaPrivateKeyPkcs8, state.rsaSigningKeyPkcs8);
    state.sessionKeyRaw =
      typeof payload.sessionKeyRaw === "string"
        ? b64decode(payload.sessionKeyRaw)
        : null;
    state.rsaPrivateKeyPkcs8 = newRsaPkcs8;
    state.rsaPrivateKey = newRsaKey;
    state.rsaSigningKeyPkcs8 = newSignPkcs8;
    state.rsaSigningKey = newSignKey;
    state.rsaPublicKey = null;
    state.masterkeyCache = {};
    state.userID = payload.userID;
    state.sessionId = payload.sessionId || null;

    // Public key is re-fetched, unchanged from current behaviour.
    try {
      const users = await jsonFetch("/api/user-directory");
      const me = (users.users || []).find((u) => u.username === payload.userID);
      if (me) {
        state.rsaPublicKey = await crypto.subtle.importKey(
          "spki",
          b64decode(me.rsa_public_key),
          { name: "RSA-OAEP", hash: "SHA-256" },
          true,
          ["encrypt"],
        );
      }
    } catch {
      /* user.read may not be granted */
    }

    state.initPromise = null;
    await saveReloadSession();
    return true;
  },

  async ownRsaPublicKeyDer() {
    const pub = await ensureOwnRsaPublicKey();
    return new Uint8Array(await crypto.subtle.exportKey("spki", pub));
  },

  async userRsaPublicKeyDer(username) {
    const users = await jsonFetch("/api/user-directory");
    const u = (users.users || []).find((x) => x.username === username);
    if (!u) throw new Error("SecureAuth: user not found: " + username);
    return b64decode(u.rsa_public_key);
  },

  async getMasterkey(authId) {
    return new Uint8Array(await resolveMasterkey(authId));
  },

  forgetMasterkey(authId) {
    const mk = state.masterkeyCache[authId];
    if (mk) {
      zeroise(mk);
      delete state.masterkeyCache[authId];
    }
  },

  setBootstrapToken(token) {
    state.bootstrapToken = token;
  },

  // -------------------------------------------------------------------------
  // 2FA / TOTP methods
  // -------------------------------------------------------------------------

  async get2faStatus() {
    return jsonFetch("/api/2fa/status");
  },

  async begin2faSetup() {
    return jsonFetch("/api/2fa/setup/begin", {});
  },

  async finish2faSetup(setupData, code) {
    const cleanCode = (code || "").replace(/\s/g, "");
    const result = await jsonFetch("/api/2fa/setup/finish", {
      challengeId: setupData.challengeId,
      sealedSecret: setupData.sealedSecret,
      code: cleanCode,
    });
    await completePendingTotpLogin();
    return result;
  },

  async verify2fa(code) {
    const cleanCode = (code || "").replace(/\s/g, "");
    const result = await jsonFetch("/api/2fa/verify", { code: cleanCode });
    await completePendingTotpLogin();
    return result;
  },

  async disable2fa(code) {
    const cleanCode = (code || "").replace(/\s/g, "");
    const result = await jsonFetch("/api/2fa/disable", { code: cleanCode });
    await completePendingTotpLogin();
    return result;
  },
};

if (typeof window !== "undefined") {
  const SENSITIVE = new Set([
    "getMasterkey",
    "forgetMasterkey",
    "currentRsaPrivateKey",
    "currentRsaSigningKey",
    "currentRsaPublicKey",
    "exportSession",
    "importSession",
  ]);

  window.SecureAuth = new Proxy(SecureAuth, {
    get(target, prop) {
      if (typeof prop === "string" && SENSITIVE.has(prop)) return undefined;
      const v = target[prop];
      return typeof v === "function" ? v.bind(target) : v;
    },
  });

  // Raw (un-proxied) reference used by session-lock.js for exportSession /
  // importSession, which are intentionally hidden from window.SecureAuth.
  window.__saModule = { SecureAuth };
}



export async function unwrapForSession(bytes){return rsaUnwrapMasterkey(bytes,state.rsaPrivateKey);}
