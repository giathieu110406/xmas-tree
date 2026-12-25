import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { put, del, list } from "@vercel/blob";
import { handleUpload } from "@vercel/blob/client";

const ROOT = process.cwd();
const CONFIG_FILE = path.join(ROOT, "config.json");
const PROFILES_DIR = path.join(ROOT, "profiles");
const PHOTO_DIR = path.join(ROOT, "assets", "photos");
const MUSIC_DIR = path.join(ROOT, "assets", "music");

const BLOB_PREFIX = "xmas/";
const BLOB_PROFILES_PREFIX = `${BLOB_PREFIX}profiles/`;
const BLOB_PHOTOS_PREFIX = `${BLOB_PREFIX}photos/`;
const BLOB_MUSIC_PREFIX = `${BLOB_PREFIX}music/`;
const BLOB_PASSWORDS_PATH = `${BLOB_PREFIX}meta/passwords.enc`;

const DEFAULT_SEED_PASSWORD = "2512";
const ADMIN_PASSWORD = String(process.env.ADMIN_PASSWORD || "1104").trim().toLowerCase();
const TOKEN_SECRET = process.env.ADMIN_SECRET || process.env.BLOB_READ_WRITE_TOKEN || "local-fallback-secret";
const ADMIN_TOKEN_TTL_MS = 12 * 3600 * 1000;
const MAX_UPLOAD = 60 * 1024 * 1024; // 60 MB

const PHOTO_EXT = [".jpg", ".jpeg", ".png", ".webp", ".gif"];
const MUSIC_EXT = [".mp3", ".m4a", ".ogg", ".wav", ".aac"];
const PHOTO_CONTENT_TYPES = ["image/jpeg", "image/png", "image/webp", "image/gif"];
const MUSIC_CONTENT_TYPES = [
  "audio/mpeg",
  "audio/mp3",
  "audio/mp4",
  "audio/x-m4a",
  "audio/ogg",
  "audio/wav",
  "audio/x-wav",
  "audio/aac",
];

const DEFAULT_CONFIG = {
  recipient: "You",
  wish: "Wishing you a warm and joyful Christmas.",
  signature: "— With love",
  leafColor: "#20c268",
  music: "assets/music/song1_yihuik.mp3",
  photos: [],
};

// ---------- helpers ----------
const sortNames = (a, b) => a.localeCompare(b, undefined, { numeric: true });

function isHexColor(v) {
  return typeof v === "string" && /^#[0-9a-f]{6}$/i.test(v);
}

function isHttpUrl(v) {
  return typeof v === "string" && /^https?:\/\//i.test(v);
}

function isVercelBlobUrl(v) {
  if (!isHttpUrl(v)) return false;
  try {
    const u = new URL(v);
    return u.protocol === "https:" && u.hostname.endsWith(".blob.vercel-storage.com");
  } catch {
    return false;
  }
}

function normalizePassword(raw) {
  return String(raw || "").trim().toLowerCase();
}

function hashPassword(raw) {
  return crypto.createHash("sha256").update(normalizePassword(raw), "utf8").digest("hex");
}

const ADMIN_SETTINGS_HASH = hashPassword(ADMIN_PASSWORD);

function isNumericPassword(raw) {
  return /^\d+$/.test(normalizePassword(raw));
}

function isValidHash(h) {
  return typeof h === "string" && /^[0-9a-f]{64}$/.test(h);
}

function cleanName(raw, exts) {
  const base = path.basename(String(raw || "")).normalize("NFC");
  const ext = path.extname(base).toLowerCase();
  if (!exts.includes(ext)) return null;
  const stem = base
    .slice(0, -ext.length)
    .replace(/[^\p{L}\p{N}._ -]+/gu, "_")
    .replace(/^[.\s]+/, "")
    .trim()
    .slice(0, 80);
  return (stem || "file") + ext;
}

function getHeader(req, name) {
  const target = name.toLowerCase();
  if (req.headers?.get && typeof req.headers.get === "function") {
    return req.headers.get(target) || "";
  }
  const val = req.headers?.[target];
  return Array.isArray(val) ? val[0] : (val || "");
}

function sameOrigin(req) {
  const origin = getHeader(req, "origin");
  if (!origin) return true;
  const host = getHeader(req, "x-forwarded-host") || getHeader(req, "host");
  if (!host) return false;
  return origin === `https://${host}` || origin === `http://${host}`;
}

function send(res, status, body, type = "application/json; charset=utf-8") {
  res.statusCode = status;
  res.setHeader("Content-Type", type);
  res.setHeader("Cache-Control", "no-store");
  res.end(typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

async function readRawBody(req) {
  if (Buffer.isBuffer(req.body)) return req.body;
  if (typeof req.body === "string") return Buffer.from(req.body, "utf8");
  if (req.body && typeof req.body === "object") {
    return Buffer.from(JSON.stringify(req.body), "utf8");
  }
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_UPLOAD) {
        reject(Object.assign(new Error("File quá lớn (tối đa 60 MB)"), { status: 413 }));
        req.destroy();
      } else {
        chunks.push(c);
      }
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object" && !Buffer.isBuffer(req.body)) {
    return req.body;
  }
  const raw = await readRawBody(req);
  const text = raw.toString("utf8");
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw Object.assign(new Error("JSON không hợp lệ"), { status: 400 });
  }
}

// ---------- Stateless Admin Token (HMAC-SHA256) ----------
function signPayload(payloadB64) {
  return crypto.createHmac("sha256", TOKEN_SECRET).update(payloadB64, "utf8").digest("hex");
}

function issueAdminToken() {
  const payloadB64 = Buffer.from(
    JSON.stringify({ role: "admin", exp: Date.now() + ADMIN_TOKEN_TTL_MS }),
    "utf8"
  ).toString("base64url");
  return `${payloadB64}.${signPayload(payloadB64)}`;
}

function isAdminReq(req) {
  const token = getHeader(req, "x-admin-token");
  if (typeof token !== "string" || !token.includes(".")) return false;
  const parts = token.split(".");
  if (parts.length !== 2) return false;
  const [payloadB64, sigHex] = parts;
  if (!payloadB64 || !/^[0-9a-f]{64}$/i.test(sigHex)) return false;
  const expectedHex = signPayload(payloadB64);
  const sigBuf = Buffer.from(sigHex, "hex");
  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return false;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
    return parsed?.role === "admin" && typeof parsed?.exp === "number" && parsed.exp > Date.now();
  } catch {
    return false;
  }
}

// ---------- Blob helpers ----------
async function listAllBlobs(prefix) {
  const all = [];
  let cursor;
  do {
    const page = await list({ prefix, cursor, limit: 1000 });
    if (Array.isArray(page.blobs)) all.push(...page.blobs);
    cursor = page.hasMore ? page.cursor : undefined;
  } while (cursor);
  return all;
}

async function findBlobByPathname(pathname) {
  const blobs = await listAllBlobs(pathname);
  return blobs.find((b) => b.pathname === pathname) || null;
}

function bustUrl(url) {
  const sep = url.includes("?") ? "&" : "?";
  return `${url}${sep}t=${Date.now()}`;
}

async function fetchBlobBuffer(url) {
  const res = await fetch(bustUrl(url), { cache: "no-store" });
  if (!res.ok) return null;
  const ab = await res.arrayBuffer();
  return Buffer.from(ab);
}

async function fetchBlobJson(url) {
  const res = await fetch(bustUrl(url), { cache: "no-store" });
  if (!res.ok) return null;
  try {
    return await res.json();
  } catch {
    return null;
  }
}

// ---------- Encrypted password map (AES-256-GCM) ----------
const PW_KEY = crypto.createHash("sha256").update(`pw-map:${TOKEN_SECRET}`, "utf8").digest();

function encryptJson(obj) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", PW_KEY, iv);
  const plaintext = Buffer.from(JSON.stringify(obj), "utf8");
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([iv, tag, encrypted]);
}

function decryptJson(buf) {
  if (!buf || buf.length < 28) return null;
  try {
    const iv = buf.subarray(0, 12);
    const tag = buf.subarray(12, 28);
    const encrypted = buf.subarray(28);
    const decipher = crypto.createDecipheriv("aes-256-gcm", PW_KEY, iv);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(encrypted), decipher.final()]);
    const parsed = JSON.parse(plaintext.toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return null;
  }
}

async function readPasswordMap() {
  try {
    const blob = await findBlobByPathname(BLOB_PASSWORDS_PATH);
    if (!blob) return {};
    const buf = await fetchBlobBuffer(blob.url);
    return decryptJson(buf) || {};
  } catch {
    return {};
  }
}

async function writePasswordMap(map) {
  const payload = encryptJson(map);
  await put(BLOB_PASSWORDS_PATH, payload, {
    access: "public",
    addRandomSuffix: false,
    allowOverwrite: true,
    contentType: "application/octet-stream",
    cacheControlMaxAge: 0,
  });
}

async function recordPassword(hash, rawPassword, oldHash = "") {
  if (!isValidHash(hash)) return;
  const map = await readPasswordMap();
  if (oldHash && oldHash !== hash) delete map[oldHash];
  const clean = normalizePassword(rawPassword);
  if (clean) map[hash] = clean;
  await writePasswordMap(map);
}

async function deletePasswordRecord(hash) {
  const map = await readPasswordMap();
  if (hash in map) {
    delete map[hash];
    await writePasswordMap(map);
  }
}

// ---------- Static assets + Blob assets ----------
async function listStaticFiles(dir, exts) {
  try {
    const names = await fs.readdir(dir);
    return names.filter((n) => exts.includes(path.extname(n).toLowerCase())).sort(sortNames);
  } catch {
    return [];
  }
}

async function getAssetCatalog() {
  const [staticPhotos, staticSongs, blobPhotos, blobSongs] = await Promise.all([
    listStaticFiles(PHOTO_DIR, PHOTO_EXT),
    listStaticFiles(MUSIC_DIR, MUSIC_EXT),
    listAllBlobs(BLOB_PHOTOS_PREFIX).catch(() => []),
    listAllBlobs(BLOB_MUSIC_PREFIX).catch(() => []),
  ]);

  const blobPhotoUrls = blobPhotos
    .filter((b) => PHOTO_EXT.includes(path.extname(b.pathname).toLowerCase()))
    .map((b) => b.url);
  const blobSongUrls = blobSongs
    .filter((b) => MUSIC_EXT.includes(path.extname(b.pathname).toLowerCase()))
    .map((b) => b.url);

  const allPhotos = Array.from(
    new Set([...staticPhotos.map((n) => `assets/photos/${n}`), ...blobPhotoUrls])
  );
  const songs = Array.from(new Set([...staticSongs, ...blobSongUrls]));

  return {
    staticPhotos,
    staticSongs,
    blobPhotoUrls,
    blobSongUrls,
    allPhotos,
    songs,
  };
}

function sanitizeProfile(saved, catalog) {
  const cfg = { ...DEFAULT_CONFIG };
  for (const k of ["recipient", "wish", "signature"]) {
    if (typeof saved?.[k] === "string") cfg[k] = saved[k].slice(0, 500);
  }
  if (isHexColor(saved?.leafColor)) cfg.leafColor = saved.leafColor;

  const validBlobPhotos = new Set(catalog.blobPhotoUrls);
  if (Array.isArray(saved?.photos)) {
    const seen = new Set();
    const listOut = [];
    for (const p of saved.photos) {
      const s = String(p || "");
      if (isHttpUrl(s)) {
        if ((isVercelBlobUrl(s) || validBlobPhotos.has(s)) && !seen.has(s)) {
          seen.add(s);
          listOut.push(s);
        }
      } else {
        const n = path.basename(s);
        if (catalog.staticPhotos.includes(n)) {
          const rel = `assets/photos/${n}`;
          if (!seen.has(rel)) {
            seen.add(rel);
            listOut.push(rel);
          }
        }
      }
    }
    cfg.photos = listOut;
  } else {
    cfg.photos = [];
  }

  const validBlobSongs = new Set(catalog.blobSongUrls);
  if (typeof saved?.music === "string") {
    if (saved.music === "") {
      cfg.music = "";
    } else if (isHttpUrl(saved.music)) {
      if (isVercelBlobUrl(saved.music) || validBlobSongs.has(saved.music)) {
        cfg.music = saved.music;
      } else {
        cfg.music = catalog.staticSongs[0] ? `assets/music/${catalog.staticSongs[0]}` : (catalog.blobSongUrls[0] || "");
      }
    } else {
      const m = path.basename(saved.music);
      cfg.music = catalog.staticSongs.includes(m)
        ? `assets/music/${m}`
        : (catalog.staticSongs[0] ? `assets/music/${catalog.staticSongs[0]}` : (catalog.blobSongUrls[0] || ""));
    }
  } else {
    cfg.music = catalog.staticSongs[0] ? `assets/music/${catalog.staticSongs[0]}` : (catalog.blobSongUrls[0] || "");
  }

  return cfg;
}

// ---------- Profile storage ----------
function profileBlobPath(hash) {
  if (!isValidHash(hash)) return null;
  return `${BLOB_PROFILES_PREFIX}${hash}.json`;
}

async function listProfileBlobs() {
  const blobs = await listAllBlobs(BLOB_PROFILES_PREFIX);
  return blobs.filter((b) => /^[0-9a-f]{64}\.json$/.test(path.basename(b.pathname)));
}

async function writeProfile(hash, cfg) {
  const blobPath = profileBlobPath(hash);
  if (!blobPath) throw new Error("Hash không hợp lệ");
  const clean = {
    recipient: cfg.recipient,
    wish: cfg.wish,
    signature: cfg.signature,
    leafColor: cfg.leafColor,
    music: cfg.music,
    photos: cfg.photos,
  };
  await put(blobPath, JSON.stringify(clean, null, 2) + "\n", {
    access: "public",
    addRandomSuffix: false,
    allowOverwrite: true,
    contentType: "application/json",
    cacheControlMaxAge: 0,
  });
}

async function readLocalConfigFallback() {
  let saved = {};
  try {
    saved = JSON.parse(await fs.readFile(CONFIG_FILE, "utf8"));
  } catch {}
  return { ...DEFAULT_CONFIG, ...saved };
}

async function ensureSeedProfiles() {
  const existing = await listProfileBlobs();
  if (existing.length > 0) return existing;

  const catalog = await getAssetCatalog();
  const seedHash = hashPassword(DEFAULT_SEED_PASSWORD);
  const seeded = [];

  let localFiles = [];
  try {
    const names = await fs.readdir(PROFILES_DIR);
    localFiles = names.filter((n) => /^[0-9a-f]{64}\.json$/.test(n));
  } catch {}

  if (localFiles.length > 0) {
    for (const file of localFiles) {
      const hash = file.slice(0, -5);
      try {
        const saved = JSON.parse(await fs.readFile(path.join(PROFILES_DIR, file), "utf8"));
        const cfg = sanitizeProfile(saved, catalog);
        await writeProfile(hash, cfg);
        seeded.push(hash);
      } catch (err) {
        console.error(`Seed profile ${file} failed:`, err);
      }
    }
  }

  if (seeded.length === 0) {
    const fallback = await readLocalConfigFallback();
    const cfg = sanitizeProfile(fallback, catalog);
    await writeProfile(seedHash, cfg);
    seeded.push(seedHash);
  }

  if (seeded.includes(seedHash)) {
    const pwMap = await readPasswordMap();
    if (!pwMap[seedHash]) {
      pwMap[seedHash] = DEFAULT_SEED_PASSWORD;
      await writePasswordMap(pwMap);
    }
  }

  return await listProfileBlobs();
}

async function readProfile(hash, catalogOpt = null) {
  if (!isValidHash(hash)) return null;
  const blobPath = profileBlobPath(hash);
  const blob = await findBlobByPathname(blobPath);
  if (!blob) return null;
  const saved = await fetchBlobJson(blob.url);
  if (!saved) return null;
  const catalog = catalogOpt || (await getAssetCatalog());
  const profile = sanitizeProfile(saved, catalog);
  return {
    profile,
    songs: catalog.songs,
    allPhotos: catalog.allPhotos,
  };
}

async function listProfiles(includePasswords = false, catalogOpt = null, profileBlobsOpt = null) {
  const blobs = profileBlobsOpt || (await listProfileBlobs());
  const catalog = catalogOpt || (await getAssetCatalog());
  const pwMap = includePasswords ? await readPasswordMap() : null;

  const items = [];
  await Promise.all(
    blobs.map(async (blob) => {
      const hash = path.basename(blob.pathname).slice(0, -5);
      if (!isValidHash(hash)) return;
      try {
        const saved = await fetchBlobJson(blob.url);
        if (!saved) return;
        const p = sanitizeProfile(saved, catalog);
        const item = {
          hash,
          recipient: p.recipient,
          leafColor: p.leafColor,
          photoCount: p.photos.length,
          music: p.music,
        };
        if (includePasswords) item.password = pwMap[hash] || "";
        items.push(item);
      } catch {}
    })
  );

  items.sort((a, b) => a.recipient.localeCompare(b.recipient, undefined, { numeric: true }));
  return items;
}

async function isPhotoUsedByAnyProfile(target) {
  const blobs = await listProfileBlobs();
  for (const blob of blobs) {
    try {
      const saved = await fetchBlobJson(blob.url);
      if (!Array.isArray(saved?.photos)) continue;
      if (saved.photos.some((p) => String(p) === target || (!isHttpUrl(target) && path.basename(String(p)) === target))) {
        return true;
      }
    } catch {}
  }
  return false;
}

// ---------- Main Handler ----------
export default async function handler(req, res) {
  try {
    const host = getHeader(req, "x-forwarded-host") || getHeader(req, "host") || "localhost";
    const proto = getHeader(req, "x-forwarded-proto") || "https";
    const url = new URL(req.url || "/", `${proto}://${host}`);
    if ((url.pathname === "/api" || url.pathname === "/api/") && url.searchParams.has("__path")) {
      const sub = url.searchParams.get("__path").replace(/^\/+/, "");
      url.pathname = `/api/${sub}`;
      url.searchParams.delete("__path");
    }
    const method = (req.method || "GET").toUpperCase();

    if (method !== "GET" && method !== "OPTIONS" && !sameOrigin(req)) {
      return send(res, 403, { error: "Forbidden" });
    }

    if (method === "OPTIONS") {
      res.statusCode = 204;
      res.end();
      return;
    }

    // GET /api/status
    if (url.pathname === "/api/status" && method === "GET") {
      const profileBlobs = await ensureSeedProfiles();
      const catalog = await getAssetCatalog();
      return send(res, 200, {
        editable: true,
        uploadMode: "blob",
        profileCount: profileBlobs.length,
        songs: catalog.songs,
        allPhotos: catalog.allPhotos,
      });
    }

    // POST /api/unlock
    if (url.pathname === "/api/unlock" && method === "POST") {
      await ensureSeedProfiles();
      const body = await readJsonBody(req);
      const targetHash = isValidHash(body.hash)
        ? body.hash
        : (typeof body.password === "string" && isNumericPassword(body.password) ? hashPassword(body.password) : "");
      if (!isValidHash(targetHash)) {
        return send(res, 400, { error: "Mật khẩu chỉ gồm chữ số (0-9)" });
      }
      if (targetHash === ADMIN_SETTINGS_HASH) {
        return send(res, 200, { admin: true, editable: true, uploadMode: "blob", adminToken: issueAdminToken() });
      }
      const found = await readProfile(targetHash);
      if (!found) {
        return send(res, 404, { error: "Mật khẩu chưa đúng" });
      }
      if (typeof body.password === "string" && isNumericPassword(body.password)) {
        const map = await readPasswordMap();
        if (!map[targetHash]) await recordPassword(targetHash, body.password);
      }
      const payload = {
        ...found.profile,
        hash: targetHash,
        songs: found.songs,
        editable: true,
        uploadMode: "blob",
      };
      if (isAdminReq(req)) {
        payload.allPhotos = found.allPhotos;
        payload.password = (await readPasswordMap())[targetHash] || "";
      }
      return send(res, 200, payload);
    }

    // POST /api/profiles/create
    if (url.pathname === "/api/profiles/create" && method === "POST") {
      await ensureSeedProfiles();
      const body = await readJsonBody(req);
      const passRaw = typeof body.password === "string" ? normalizePassword(body.password) : "";
      if (!passRaw || !isNumericPassword(passRaw) || passRaw.length < 4 || passRaw.length > 20) {
        return send(res, 400, { error: "Mật khẩu phải gồm 4–20 chữ số (0-9)" });
      }
      const targetHash = hashPassword(passRaw);
      if (targetHash === ADMIN_SETTINGS_HASH) {
        return send(res, 400, { error: "Mật khẩu 1104 dành riêng cho Quản trị" });
      }
      const existingBlob = await findBlobByPathname(profileBlobPath(targetHash));
      if (existingBlob) {
        return send(res, 409, { error: "Mật khẩu này đã có người dùng, vui lòng chọn mật khẩu khác" });
      }
      const catalog = await getAssetCatalog();
      const recipient = typeof body.recipient === "string" && body.recipient.trim() ? body.recipient.trim() : "You";
      const wish = typeof body.wish === "string" && body.wish.trim() ? body.wish.trim() : DEFAULT_CONFIG.wish;
      const signature = typeof body.signature === "string" && body.signature.trim() ? body.signature.trim() : DEFAULT_CONFIG.signature;
      const leafColor = isHexColor(body.leafColor) ? body.leafColor : DEFAULT_CONFIG.leafColor;
      const music = catalog.staticSongs[0] ? `assets/music/${catalog.staticSongs[0]}` : (catalog.blobSongUrls[0] || "");
      const savedProfile = sanitizeProfile({ recipient, wish, signature, leafColor, music, photos: [] }, catalog);
      await writeProfile(targetHash, savedProfile);
      await recordPassword(targetHash, passRaw);
      return send(res, 201, {
        ...savedProfile,
        hash: targetHash,
        songs: catalog.songs,
        editable: true,
        uploadMode: "blob",
      });
    }

    // POST /api/blob-upload (Vercel Blob client direct upload token endpoint)
    if (url.pathname === "/api/blob-upload" && method === "POST") {
      const body = await readJsonBody(req);
      const isAdmin = isAdminReq(req);
      const jsonResponse = await handleUpload({
        body,
        request: req,
        onBeforeGenerateToken: async (pathname, clientPayload) => {
          let meta = {};
          try {
            meta = clientPayload ? JSON.parse(clientPayload) : {};
          } catch {}
          const kind = meta.kind === "music" || pathname.startsWith(BLOB_MUSIC_PREFIX) ? "music" : "photo";
          const hash = typeof meta.hash === "string" ? meta.hash : "";

          if (kind === "music") {
            if (!isAdmin) throw new Error("Cần quyền Quản trị (1104) để tải nhạc lên");
            if (!pathname.startsWith(BLOB_MUSIC_PREFIX)) throw new Error("Đường dẫn nhạc không hợp lệ");
            return {
              allowedContentTypes: MUSIC_CONTENT_TYPES,
              maximumSizeInBytes: MAX_UPLOAD,
              addRandomSuffix: true,
            };
          }

          // Photo upload: allow admin OR valid existing profile hash
          if (!isAdmin) {
            if (!isValidHash(hash)) throw new Error("Mã hồ sơ không hợp lệ");
            const exists = await findBlobByPathname(profileBlobPath(hash));
            if (!exists) throw new Error("Không tìm thấy cây thông");
          }
          if (!pathname.startsWith(BLOB_PHOTOS_PREFIX)) throw new Error("Đường dẫn ảnh không hợp lệ");
          return {
            allowedContentTypes: PHOTO_CONTENT_TYPES,
            maximumSizeInBytes: MAX_UPLOAD,
            addRandomSuffix: true,
          };
        },
        onUploadCompleted: async () => {},
      });
      return send(res, 200, jsonResponse);
    }

    // POST /api/profiles/:hash/contribute-photo
    const contributeMatch = /^\/api\/profiles\/([0-9a-f]{64})\/contribute-photo$/.exec(url.pathname);
    if (contributeMatch && method === "POST") {
      await ensureSeedProfiles();
      const hash = contributeMatch[1];
      const found = await readProfile(hash);
      if (!found) return send(res, 404, { error: "Không tìm thấy cây thông" });

      const contentType = getHeader(req, "content-type").toLowerCase();
      let photoUrl = "";

      if (contentType.includes("application/json")) {
        const body = await readJsonBody(req);
        if (!isVercelBlobUrl(body?.url)) {
          return send(res, 400, { error: "URL ảnh không hợp lệ" });
        }
        photoUrl = body.url;
      } else {
        const name = cleanName(url.searchParams.get("name"), PHOTO_EXT);
        if (!name) return send(res, 400, { error: "Định dạng ảnh không hỗ trợ" });
        const data = await readRawBody(req);
        if (!data || data.length === 0) return send(res, 400, { error: "File ảnh rỗng" });
        const blob = await put(`${BLOB_PHOTOS_PREFIX}${name}`, data, {
          access: "public",
          addRandomSuffix: true,
          contentType: contentType || undefined,
        });
        photoUrl = blob.url;
      }

      const updatedPhotos = found.profile.photos.includes(photoUrl)
        ? found.profile.photos
        : [...found.profile.photos, photoUrl];
      await writeProfile(hash, { ...found.profile, photos: updatedPhotos });
      return send(res, 200, { path: photoUrl, photos: updatedPhotos });
    }

    // GET /api/profiles (admin)
    if (url.pathname === "/api/profiles" && method === "GET") {
      if (!isAdminReq(req)) return send(res, 403, { error: "Cần quyền Quản trị (1104)" });
      const profileBlobs = await ensureSeedProfiles();
      const catalog = await getAssetCatalog();
      const profiles = await listProfiles(true, catalog, profileBlobs);
      return send(res, 200, {
        profiles,
        songs: catalog.songs,
        allPhotos: catalog.allPhotos,
        editable: true,
        uploadMode: "blob",
      });
    }

    // GET /api/profiles/:hash
    const profileMatch = /^\/api\/profiles\/([0-9a-f]{64})$/.exec(url.pathname);
    if (profileMatch && method === "GET") {
      await ensureSeedProfiles();
      const hash = profileMatch[1];
      const found = await readProfile(hash);
      if (!found) return send(res, 404, { error: "Không tìm thấy hồ sơ" });
      const payload = {
        ...found.profile,
        hash,
        songs: found.songs,
        editable: true,
        uploadMode: "blob",
      };
      if (isAdminReq(req)) {
        payload.allPhotos = found.allPhotos;
        payload.password = (await readPasswordMap())[hash] || "";
      }
      return send(res, 200, payload);
    }

    // POST /api/profiles (admin)
    if (url.pathname === "/api/profiles" && method === "POST") {
      if (!isAdminReq(req)) return send(res, 403, { error: "Cần quyền Quản trị (1104)" });
      await ensureSeedProfiles();
      const body = await readJsonBody(req);
      const oldHash = isValidHash(body.hash) ? body.hash : "";
      const newPassRaw = typeof body.newPassword === "string" ? normalizePassword(body.newPassword) : "";
      if (newPassRaw && !isNumericPassword(newPassRaw)) {
        return send(res, 400, { error: "Mật khẩu chỉ được chứa chữ số (0-9)" });
      }
      if (newPassRaw && hashPassword(newPassRaw) === ADMIN_SETTINGS_HASH) {
        return send(res, 400, { error: "Mật khẩu 1104 được dành riêng cho phần Cài đặt" });
      }
      const targetHash = newPassRaw ? hashPassword(newPassRaw) : oldHash;
      if (!isValidHash(targetHash)) {
        return send(res, 400, { error: "Vui lòng nhập mật khẩu cho hồ sơ mới" });
      }
      if (targetHash !== oldHash) {
        const collision = await findBlobByPathname(profileBlobPath(targetHash));
        if (collision) {
          return send(res, 409, { error: "Mật khẩu này đã được dùng cho một hồ sơ khác" });
        }
      }

      const catalog = await getAssetCatalog();
      const existing = oldHash ? (await readProfile(oldHash, catalog))?.profile : null;
      const merged = {
        ...(existing || DEFAULT_CONFIG),
        recipient: typeof body.recipient === "string" ? body.recipient : (existing?.recipient ?? DEFAULT_CONFIG.recipient),
        wish: typeof body.wish === "string" ? body.wish : (existing?.wish ?? DEFAULT_CONFIG.wish),
        signature: typeof body.signature === "string" ? body.signature : (existing?.signature ?? DEFAULT_CONFIG.signature),
        leafColor: isHexColor(body.leafColor) ? body.leafColor : (existing?.leafColor ?? DEFAULT_CONFIG.leafColor),
        music: typeof body.music === "string" ? body.music : (existing?.music ?? ""),
        photos: Array.isArray(body.photos) ? body.photos : (existing?.photos ?? []),
      };
      const savedProfile = sanitizeProfile(merged, catalog);
      await writeProfile(targetHash, savedProfile);

      if (oldHash && oldHash !== targetHash) {
        await del(profileBlobPath(oldHash)).catch(() => {});
      }
      if (newPassRaw) {
        await recordPassword(targetHash, newPassRaw, oldHash);
      }
      const pwMap = await readPasswordMap();
      const profiles = await listProfiles(true, catalog);

      return send(res, 200, {
        ...savedProfile,
        hash: targetHash,
        password: pwMap[targetHash] || "",
        profiles,
        songs: catalog.songs,
        allPhotos: catalog.allPhotos,
        editable: true,
        uploadMode: "blob",
      });
    }

    // DELETE /api/profiles?hash=... (admin)
    if (url.pathname === "/api/profiles" && method === "DELETE") {
      if (!isAdminReq(req)) return send(res, 403, { error: "Cần quyền Quản trị (1104)" });
      const profileBlobs = await ensureSeedProfiles();
      const hash = url.searchParams.get("hash") || "";
      if (!isValidHash(hash)) return send(res, 400, { error: "Mã hồ sơ không hợp lệ" });
      const targetBlob = profileBlobs.find((b) => path.basename(b.pathname) === `${hash}.json`);
      if (!targetBlob) return send(res, 404, { error: "Không tìm thấy hồ sơ" });
      if (profileBlobs.length <= 1) return send(res, 400, { error: "Không thể xoá hồ sơ cuối cùng" });
      await del(targetBlob.url);
      await deletePasswordRecord(hash);
      return send(res, 200, { ok: true, profiles: await listProfiles(true) });
    }

    // /api/photos and /api/music (binary fallback & delete)
    const uploadMap = {
      "/api/photos": { prefix: BLOB_PHOTOS_PREFIX, exts: PHOTO_EXT, isPhoto: true },
      "/api/music": { prefix: BLOB_MUSIC_PREFIX, exts: MUSIC_EXT, isPhoto: false },
    };
    const uploadSpec = uploadMap[url.pathname];
    if (uploadSpec) {
      if (method === "POST") {
        if (!isAdminReq(req)) return send(res, 403, { error: "Cần quyền Quản trị (1104)" });
        const name = cleanName(url.searchParams.get("name"), uploadSpec.exts);
        if (!name) return send(res, 400, { error: "Định dạng file không hỗ trợ" });
        const data = await readRawBody(req);
        if (!data || data.length === 0) return send(res, 400, { error: "File rỗng" });
        const contentType = getHeader(req, "content-type") || undefined;
        const blob = await put(`${uploadSpec.prefix}${name}`, data, {
          access: "public",
          addRandomSuffix: true,
          contentType,
        });
        return send(res, 200, { path: blob.url });
      }
      if (method === "DELETE") {
        if (!isAdminReq(req)) return send(res, 403, { error: "Cần quyền Quản trị (1104)" });
        const rawName = url.searchParams.get("name") || "";
        if (!rawName) return send(res, 400, { error: "Tên file không hợp lệ" });
        if (isVercelBlobUrl(rawName)) {
          if (uploadSpec.isPhoto && (await isPhotoUsedByAnyProfile(rawName))) {
            return send(res, 200, { ok: true, keptOnBlob: true });
          }
          await del(rawName).catch(() => {});
          return send(res, 200, { ok: true });
        }
        return send(res, 200, { ok: true, static: true });
      }
    }

    return send(res, 404, { error: "Not found" });
  } catch (err) {
    console.error("API error:", err);
    if (!res.headersSent) {
      return send(res, err?.status || 500, { error: err?.message || "Lỗi server" });
    }
  }
}
