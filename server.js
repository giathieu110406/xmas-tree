// Server chạy trên máy của bạn để mở trang cây thông và cho nút ⚙ Settings
// ghi ảnh / nhạc / lời chúc thẳng vào thư mục này.
// Không cần cài thư viện nào: chỉ cần Node.js. Chạy: node server.js
// Server chỉ nghe ở 127.0.0.1 nên máy khác trong mạng không truy cập được.

import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import { exec } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_FILE = path.join(ROOT, "config.json");
const PROFILES_DIR = path.join(ROOT, "profiles");
const PASSWORDS_FILE = path.join(PROFILES_DIR, ".passwords.json");
const PHOTO_DIR = path.join(ROOT, "assets", "photos");
const MUSIC_DIR = path.join(ROOT, "assets", "music");
const HOST = "127.0.0.1";
const START_PORT = Number(process.env.PORT) || 3000;
const MAX_UPLOAD = 60 * 1024 * 1024; // 60 MB
const DEFAULT_SEED_PASSWORD = "2512";
const ADMIN_SETTINGS_PASSWORD = "1104";

const PHOTO_EXT = [".jpg", ".jpeg", ".png", ".webp", ".gif"];
const MUSIC_EXT = [".mp3", ".m4a", ".ogg", ".wav", ".aac"];

const DEFAULT_CONFIG = {
  recipient: "You",
  wish: "Wishing you a warm and joyful Christmas.",
  signature: "— With love",
  leafColor: "#20c268",
  music: "assets/music/song1_yihuik.mp3",
  photos: [],
};

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
  ".svg": "image/svg+xml",
  ".mp3": "audio/mpeg",
  ".m4a": "audio/mp4",
  ".ogg": "audio/ogg",
  ".wav": "audio/wav",
  ".aac": "audio/aac",
  ".glb": "model/gltf-binary",
};

// ---------- helpers ----------
const sortNames = (a, b) => a.localeCompare(b, undefined, { numeric: true });

async function listFiles(dir, exts) {
  await fs.mkdir(dir, { recursive: true });
  const names = await fs.readdir(dir);
  return names.filter((n) => exts.includes(path.extname(n).toLowerCase())).sort(sortNames);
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

async function uniqueName(dir, name) {
  const ext = path.extname(name);
  const stem = name.slice(0, -ext.length);
  let candidate = name;
  for (let i = 2; ; i++) {
    try {
      await fs.access(path.join(dir, candidate));
      candidate = `${stem} (${i})${ext}`;
    } catch {
      return candidate;
    }
  }
}

function insideDir(dir, name) {
  const full = path.resolve(dir, name);
  return full.startsWith(dir + path.sep) ? full : null;
}

function isHexColor(v) {
  return typeof v === "string" && /^#[0-9a-f]{6}$/i.test(v);
}

function normalizePassword(raw) {
  return String(raw || "").trim().toLowerCase();
}

function hashPassword(raw) {
  return crypto.createHash("sha256").update(normalizePassword(raw), "utf8").digest("hex");
}

const ADMIN_SETTINGS_HASH = hashPassword(ADMIN_SETTINGS_PASSWORD);
const adminTokens = new Set();

function issueAdminToken() {
  const token = crypto.randomBytes(24).toString("hex");
  adminTokens.add(token);
  return token;
}

function isAdminReq(req) {
  const token = req.headers["x-admin-token"];
  return typeof token === "string" && adminTokens.has(token);
}

function isNumericPassword(raw) {
  return /^\d+$/.test(normalizePassword(raw));
}

function isValidHash(h) {
  return typeof h === "string" && /^[0-9a-f]{64}$/.test(h);
}

function profilePath(hash) {
  if (!isValidHash(hash)) return null;
  const full = path.resolve(PROFILES_DIR, `${hash}.json`);
  return full.startsWith(PROFILES_DIR + path.sep) ? full : null;
}

async function readPasswordMap() {
  try {
    const raw = JSON.parse(await fs.readFile(PASSWORDS_FILE, "utf8"));
    return raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  } catch {
    return {};
  }
}

async function writePasswordMap(map) {
  await fs.mkdir(PROFILES_DIR, { recursive: true });
  await fs.writeFile(PASSWORDS_FILE, JSON.stringify(map, null, 2) + "\n", "utf8");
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

function sanitizeProfile(saved, onDiskPhotos, songs) {
  const cfg = { ...DEFAULT_CONFIG };
  for (const k of ["recipient", "wish", "signature"])
    if (typeof saved[k] === "string") cfg[k] = saved[k].slice(0, 500);
  if (isHexColor(saved.leafColor)) cfg.leafColor = saved.leafColor;

  if (Array.isArray(saved.photos)) {
    const seen = new Set();
    const list = [];
    for (const p of saved.photos) {
      const n = path.basename(String(p));
      if (onDiskPhotos.includes(n) && !seen.has(n)) {
        seen.add(n);
        list.push(`assets/photos/${n}`);
      }
    }
    cfg.photos = list;
  } else {
    cfg.photos = [];
  }

  if (typeof saved.music === "string") {
    if (saved.music === "") cfg.music = "";
    else {
      const m = path.basename(saved.music);
      cfg.music = songs.includes(m) ? `assets/music/${m}` : (songs[0] ? `assets/music/${songs[0]}` : "");
    }
  } else {
    cfg.music = songs[0] ? `assets/music/${songs[0]}` : "";
  }
  return cfg;
}

async function listProfileHashes() {
  await fs.mkdir(PROFILES_DIR, { recursive: true });
  const names = await fs.readdir(PROFILES_DIR);
  return names
    .filter((n) => /^[0-9a-f]{64}\.json$/.test(n))
    .map((n) => n.slice(0, -5));
}

async function ensureSeedProfile() {
  const hashes = await listProfileHashes();
  const seedHash = hashPassword(DEFAULT_SEED_PASSWORD);
  if (hashes.length > 0) {
    if (hashes.includes(seedHash)) {
      const map = await readPasswordMap();
      if (!map[seedHash]) await recordPassword(seedHash, DEFAULT_SEED_PASSWORD);
    }
    return;
  }
  const { cfg } = await readConfig();
  await writeProfile(seedHash, cfg);
  await recordPassword(seedHash, DEFAULT_SEED_PASSWORD);
  console.log(`+ Đã khởi tạo hồ sơ mặc định (mật khẩu: ${DEFAULT_SEED_PASSWORD})`);
}

async function readProfile(hash) {
  const full = profilePath(hash);
  if (!full) return null;
  let saved;
  try {
    saved = JSON.parse(await fs.readFile(full, "utf8"));
  } catch {
    return null;
  }
  const onDiskPhotos = await listFiles(PHOTO_DIR, PHOTO_EXT);
  const songs = await listFiles(MUSIC_DIR, MUSIC_EXT);
  const profile = sanitizeProfile(saved, onDiskPhotos, songs);
  return {
    profile,
    songs,
    allPhotos: onDiskPhotos.map((n) => `assets/photos/${n}`),
  };
}

async function writeProfile(hash, cfg) {
  const full = profilePath(hash);
  if (!full) throw new Error("Hash không hợp lệ");
  await fs.mkdir(PROFILES_DIR, { recursive: true });
  const clean = {
    recipient: cfg.recipient,
    wish: cfg.wish,
    signature: cfg.signature,
    leafColor: cfg.leafColor,
    music: cfg.music,
    photos: cfg.photos,
  };
  await fs.writeFile(full, JSON.stringify(clean, null, 2) + "\n", "utf8");
}

async function listProfiles(includePasswords = false) {
  const hashes = await listProfileHashes();
  const onDiskPhotos = await listFiles(PHOTO_DIR, PHOTO_EXT);
  const songs = await listFiles(MUSIC_DIR, MUSIC_EXT);
  const pwMap = includePasswords ? await readPasswordMap() : null;
  const items = [];
  for (const hash of hashes) {
    try {
      const saved = JSON.parse(await fs.readFile(path.join(PROFILES_DIR, `${hash}.json`), "utf8"));
      const p = sanitizeProfile(saved, onDiskPhotos, songs);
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
  }
  items.sort((a, b) => a.recipient.localeCompare(b.recipient, undefined, { numeric: true }));
  return items;
}

async function isPhotoUsedByAnyProfile(basename) {
  const hashes = await listProfileHashes();
  for (const hash of hashes) {
    try {
      const saved = JSON.parse(await fs.readFile(path.join(PROFILES_DIR, `${hash}.json`), "utf8"));
      if (Array.isArray(saved.photos) && saved.photos.some((p) => path.basename(String(p)) === basename)) {
        return true;
      }
    } catch {}
  }
  return false;
}

async function readConfig() {
  let saved = {};
  try {
    saved = JSON.parse(await fs.readFile(CONFIG_FILE, "utf8"));
  } catch {}
  const cfg = { ...DEFAULT_CONFIG };
  for (const k of ["recipient", "wish", "signature", "music"])
    if (typeof saved[k] === "string") cfg[k] = saved[k];
  if (isHexColor(saved.leafColor)) cfg.leafColor = saved.leafColor;

  // Ảnh: giữ thứ tự đã lưu, bỏ ảnh đã bị xoá, thêm ảnh mới được chép tay vào thư mục
  const onDisk = await listFiles(PHOTO_DIR, PHOTO_EXT);
  const savedOrder = Array.isArray(saved.photos)
    ? saved.photos.map((p) => path.basename(String(p)))
    : [];
  const kept = savedOrder.filter((n) => onDisk.includes(n));
  const added = onDisk.filter((n) => !kept.includes(n));
  cfg.photos = [...kept, ...added].map((n) => `assets/photos/${n}`);

  const songs = await listFiles(MUSIC_DIR, MUSIC_EXT);
  if (cfg.music && !songs.includes(path.basename(cfg.music))) cfg.music = songs[0] ? `assets/music/${songs[0]}` : "";
  return { cfg, songs };
}

async function writeConfig(cfg) {
  await fs.writeFile(CONFIG_FILE, JSON.stringify(cfg, null, 2) + "\n", "utf8");
}

function send(res, status, body, type = "application/json; charset=utf-8") {
  res.writeHead(status, { "Content-Type": type, "Cache-Control": "no-store" });
  res.end(typeof body === "string" || Buffer.isBuffer(body) ? body : JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > MAX_UPLOAD) {
        reject(Object.assign(new Error("File quá lớn (tối đa 60 MB)"), { status: 413 }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

// Chỉ nhận yêu cầu ghi từ chính trang này (chặn trang web lạ gửi lén)
function sameOrigin(req) {
  const origin = req.headers.origin;
  return !origin || origin === `http://${req.headers.host}`;
}

// ---------- API ----------
async function handleApi(req, res, url) {
  if (req.method !== "GET" && !sameOrigin(req)) return send(res, 403, { error: "Forbidden" });

  if (url.pathname === "/api/status" && req.method === "GET") {
    await ensureSeedProfile();
    const profiles = await listProfiles();
    const songs = await listFiles(MUSIC_DIR, MUSIC_EXT);
    return send(res, 200, {
      editable: true,
      profileCount: profiles.length,
      songs,
    });
  }

  if (url.pathname === "/api/unlock" && req.method === "POST") {
    await ensureSeedProfile();
    const body = JSON.parse((await readBody(req)).toString("utf8") || "{}");
    const targetHash = isValidHash(body.hash)
      ? body.hash
      : (typeof body.password === "string" && isNumericPassword(body.password) ? hashPassword(body.password) : "");
    if (!isValidHash(targetHash)) return send(res, 400, { error: "Mật khẩu chỉ gồm chữ số (0-9)" });
    if (targetHash === ADMIN_SETTINGS_HASH) {
      return send(res, 200, { admin: true, editable: true, adminToken: issueAdminToken() });
    }
    const found = await readProfile(targetHash);
    if (!found) return send(res, 404, { error: "Mật khẩu chưa đúng" });
    if (typeof body.password === "string" && isNumericPassword(body.password)) {
      const map = await readPasswordMap();
      if (!map[targetHash]) await recordPassword(targetHash, body.password);
    }
    const payload = {
      ...found.profile,
      hash: targetHash,
      songs: found.songs,
      editable: true,
    };
    if (isAdminReq(req)) {
      payload.allPhotos = found.allPhotos;
      payload.password = (await readPasswordMap())[hash] || "";
    }
    return send(res, 200, payload);
  }

  if (url.pathname === "/api/profiles/create" && req.method === "POST") {
    await ensureSeedProfile();
    const body = JSON.parse((await readBody(req)).toString("utf8") || "{}");
    const passRaw = typeof body.password === "string" ? normalizePassword(body.password) : "";
    if (!passRaw || !isNumericPassword(passRaw) || passRaw.length < 4 || passRaw.length > 20) {
      return send(res, 400, { error: "Mật khẩu phải gồm 4–20 chữ số (0-9)" });
    }
    const targetHash = hashPassword(passRaw);
    if (targetHash === ADMIN_SETTINGS_HASH) {
      return send(res, 400, { error: "Mật khẩu 1104 dành riêng cho Quản trị" });
    }
    try {
      await fs.access(profilePath(targetHash));
      return send(res, 409, { error: "Mật khẩu này đã có người dùng, vui lòng chọn mật khẩu khác" });
    } catch {}
    const onDiskPhotos = await listFiles(PHOTO_DIR, PHOTO_EXT);
    const songs = await listFiles(MUSIC_DIR, MUSIC_EXT);
    const recipient = typeof body.recipient === "string" && body.recipient.trim() ? body.recipient.trim() : "You";
    const wish = typeof body.wish === "string" && body.wish.trim() ? body.wish.trim() : DEFAULT_CONFIG.wish;
    const signature = typeof body.signature === "string" && body.signature.trim() ? body.signature.trim() : DEFAULT_CONFIG.signature;
    const leafColor = isHexColor(body.leafColor) ? body.leafColor : DEFAULT_CONFIG.leafColor;
    const music = songs[0] ? `assets/music/${songs[0]}` : "";
    const savedProfile = sanitizeProfile({ recipient, wish, signature, leafColor, music, photos: [] }, onDiskPhotos, songs);
    await writeProfile(targetHash, savedProfile);
    await recordPassword(targetHash, passRaw);
    console.log(`+ Đã tạo hồ sơ mới: ${recipient} (${targetHash.slice(0, 8)}...)`);
    return send(res, 201, {
      ...savedProfile,
      hash: targetHash,
      songs,
      editable: true,
    });
  }

  const contributeMatch = /^\/api\/profiles\/([0-9a-f]{64})\/contribute-photo$/.exec(url.pathname);
  if (contributeMatch && req.method === "POST") {
    await ensureSeedProfile();
    const hash = contributeMatch[1];
    const found = await readProfile(hash);
    if (!found) return send(res, 404, { error: "Không tìm thấy cây thông" });
    const name = cleanName(url.searchParams.get("name"), PHOTO_EXT);
    if (!name) return send(res, 400, { error: "Định dạng ảnh không hỗ trợ" });
    const data = await readBody(req);
    if (!data || data.length === 0) return send(res, 400, { error: "File ảnh rỗng" });
    await fs.mkdir(PHOTO_DIR, { recursive: true });
    const finalName = await uniqueName(PHOTO_DIR, name);
    await fs.writeFile(path.join(PHOTO_DIR, finalName), data);
    const relPath = `assets/photos/${finalName}`;
    const updatedPhotos = [...found.profile.photos, relPath];
    await writeProfile(hash, { ...found.profile, photos: updatedPhotos });
    console.log(`+ Đã góp ảnh ${relPath} vào hồ sơ ${hash.slice(0, 8)}...`);
    return send(res, 200, { path: relPath, photos: updatedPhotos });
  }

  if (url.pathname === "/api/profiles" && req.method === "GET") {
    if (!isAdminReq(req)) return send(res, 403, { error: "Cần quyền Quản trị (1104)" });
    await ensureSeedProfile();
    const profiles = await listProfiles(true);
    const songs = await listFiles(MUSIC_DIR, MUSIC_EXT);
    const onDiskPhotos = await listFiles(PHOTO_DIR, PHOTO_EXT);
    return send(res, 200, {
      profiles,
      songs,
      allPhotos: onDiskPhotos.map((n) => `assets/photos/${n}`),
      editable: true,
    });
  }

  const profileMatch = /^\/api\/profiles\/([0-9a-f]{64})$/.exec(url.pathname);
  if (profileMatch && req.method === "GET") {
    await ensureSeedProfile();
    const hash = profileMatch[1];
    const found = await readProfile(hash);
    if (!found) return send(res, 404, { error: "Không tìm thấy hồ sơ" });
    const payload = {
      ...found.profile,
      hash,
      songs: found.songs,
      editable: true,
    };
    if (isAdminReq(req)) {
      payload.allPhotos = found.allPhotos;
      payload.password = (await readPasswordMap())[hash] || "";
    }
    return send(res, 200, payload);
  }

  if (url.pathname === "/api/profiles" && req.method === "POST") {
    if (!isAdminReq(req)) return send(res, 403, { error: "Cần quyền Quản trị (1104)" });
    await ensureSeedProfile();
    const body = JSON.parse((await readBody(req)).toString("utf8") || "{}");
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
      try {
        await fs.access(profilePath(targetHash));
        return send(res, 409, { error: "Mật khẩu này đã được dùng cho một hồ sơ khác" });
      } catch {}
    }

    const onDiskPhotos = await listFiles(PHOTO_DIR, PHOTO_EXT);
    const songs = await listFiles(MUSIC_DIR, MUSIC_EXT);
    const existing = oldHash ? (await readProfile(oldHash))?.profile : null;
    const merged = {
      ...(existing || DEFAULT_CONFIG),
      recipient: typeof body.recipient === "string" ? body.recipient : (existing?.recipient ?? DEFAULT_CONFIG.recipient),
      wish: typeof body.wish === "string" ? body.wish : (existing?.wish ?? DEFAULT_CONFIG.wish),
      signature: typeof body.signature === "string" ? body.signature : (existing?.signature ?? DEFAULT_CONFIG.signature),
      leafColor: isHexColor(body.leafColor) ? body.leafColor : (existing?.leafColor ?? DEFAULT_CONFIG.leafColor),
      music: typeof body.music === "string" ? body.music : (existing?.music ?? ""),
      photos: Array.isArray(body.photos) ? body.photos : (existing?.photos ?? []),
    };
    const savedProfile = sanitizeProfile(merged, onDiskPhotos, songs);
    await writeProfile(targetHash, savedProfile);

    if (oldHash && oldHash !== targetHash) {
      await fs.rm(profilePath(oldHash), { force: true });
    }
    if (newPassRaw) {
      await recordPassword(targetHash, newPassRaw, oldHash);
    }
    const pwMap = await readPasswordMap();

    return send(res, 200, {
      ...savedProfile,
      hash: targetHash,
      password: pwMap[targetHash] || "",
      profiles: await listProfiles(true),
      songs,
      allPhotos: onDiskPhotos.map((n) => `assets/photos/${n}`),
      editable: true,
    });
  }

  if (url.pathname === "/api/profiles" && req.method === "DELETE") {
    if (!isAdminReq(req)) return send(res, 403, { error: "Cần quyền Quản trị (1104)" });
    await ensureSeedProfile();
    const hash = url.searchParams.get("hash") || "";
    const full = profilePath(hash);
    if (!full) return send(res, 400, { error: "Mã hồ sơ không hợp lệ" });
    const hashes = await listProfileHashes();
    if (!hashes.includes(hash)) return send(res, 404, { error: "Không tìm thấy hồ sơ" });
    if (hashes.length <= 1) return send(res, 400, { error: "Không thể xoá hồ sơ cuối cùng" });
    await fs.rm(full, { force: true });
    await deletePasswordRecord(hash);
    console.log(`- Đã xoá profiles/${hash.slice(0, 8)}...json`);
    return send(res, 200, { ok: true, profiles: await listProfiles(true) });
  }

  if (url.pathname === "/api/config" && req.method === "GET") {
    const { cfg, songs } = await readConfig();
    await writeConfig(cfg);
    return send(res, 200, { ...cfg, songs, editable: true });
  }

  if (url.pathname === "/api/config" && req.method === "POST") {
    if (!isAdminReq(req)) return send(res, 403, { error: "Cần quyền Quản trị (1104)" });
    const body = JSON.parse((await readBody(req)).toString("utf8") || "{}");
    const { cfg, songs } = await readConfig();
    for (const k of ["recipient", "wish", "signature"])
      if (typeof body[k] === "string") cfg[k] = body[k].slice(0, 500);
    if (isHexColor(body.leafColor)) cfg.leafColor = body.leafColor;
    if (body.music === "") cfg.music = "";
    else if (typeof body.music === "string" && songs.includes(path.basename(body.music)))
      cfg.music = `assets/music/${path.basename(body.music)}`;
    if (Array.isArray(body.photos)) {
      const onDisk = cfg.photos.map((p) => path.basename(p));
      const order = body.photos.map((p) => path.basename(String(p))).filter((n) => onDisk.includes(n));
      const rest = onDisk.filter((n) => !order.includes(n));
      cfg.photos = [...order, ...rest].map((n) => `assets/photos/${n}`);
    }
    await writeConfig(cfg);
    return send(res, 200, { ...cfg, songs, editable: true });
  }

  const upload = { "/api/photos": [PHOTO_DIR, PHOTO_EXT, "photos"], "/api/music": [MUSIC_DIR, MUSIC_EXT, "music"] }[url.pathname];
  if (upload) {
    const [dir, exts, folder] = upload;
    if (req.method === "POST") {
      const name = cleanName(url.searchParams.get("name"), exts);
      if (!name) return send(res, 400, { error: "Định dạng file không hỗ trợ" });
      const data = await readBody(req);
      await fs.mkdir(dir, { recursive: true });
      const finalName = await uniqueName(dir, name);
      await fs.writeFile(path.join(dir, finalName), data);
      console.log(`+ Đã thêm assets/${folder}/${finalName}`);
      return send(res, 200, { path: `assets/${folder}/${finalName}` });
    }
    if (req.method === "DELETE") {
      if (!isAdminReq(req)) return send(res, 403, { error: "Cần quyền Quản trị (1104)" });
      const basename = path.basename(url.searchParams.get("name") || "");
      const full = insideDir(dir, basename);
      if (!full || !exts.includes(path.extname(full).toLowerCase()))
        return send(res, 400, { error: "Tên file không hợp lệ" });
      if (folder === "photos" && (await isPhotoUsedByAnyProfile(basename))) {
        return send(res, 200, { ok: true, keptOnDisk: true });
      }
      await fs.rm(full, { force: true });
      console.log(`- Đã xoá assets/${folder}/${basename}`);
      return send(res, 200, { ok: true });
    }
  }

  return send(res, 404, { error: "Not found" });
}

// ---------- static files ----------
async function serveStatic(req, res, url) {
  let rel = decodeURIComponent(url.pathname);
  if (rel.endsWith("/")) rel += "index.html";
  const full = path.resolve(ROOT, "." + rel);
  if (full !== ROOT && !full.startsWith(ROOT + path.sep)) return send(res, 403, "Forbidden", "text/plain");
  if (path.basename(full).startsWith(".") || rel.includes("/node_modules/") || full === path.join(ROOT, "server.js"))
    return send(res, 404, "Not found", "text/plain");
  try {
    const stat = await fs.stat(full);
    if (!stat.isFile()) throw new Error("not a file");
    const type = MIME[path.extname(full).toLowerCase()] || "application/octet-stream";
    const range = req.headers.range && /^bytes=(\d*)-(\d*)$/.exec(req.headers.range);
    if (range) {
      // cho phép tua nhạc
      const start = range[1] ? Number(range[1]) : 0;
      const end = range[2] ? Math.min(Number(range[2]), stat.size - 1) : stat.size - 1;
      const fh = await fs.open(full);
      const buf = Buffer.alloc(Math.max(0, end - start + 1));
      await fh.read(buf, 0, buf.length, start);
      await fh.close();
      res.writeHead(206, {
        "Content-Type": type,
        "Content-Range": `bytes ${start}-${end}/${stat.size}`,
        "Accept-Ranges": "bytes",
        "Content-Length": buf.length,
        "Cache-Control": "no-store",
      });
      return res.end(buf);
    }
    res.writeHead(200, { "Content-Type": type, "Content-Length": stat.size, "Accept-Ranges": "bytes", "Cache-Control": "no-store" });
    res.end(await fs.readFile(full));
  } catch {
    send(res, 404, "Not found", "text/plain");
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || HOST}`);
  try {
    if (url.pathname.startsWith("/api/")) await handleApi(req, res, url);
    else await serveStatic(req, res, url);
  } catch (err) {
    console.error(err);
    if (!res.headersSent) send(res, err.status || 500, { error: err.message || "Lỗi server" });
  }
});

function openBrowser(url) {
  if (process.env.NO_OPEN) return;
  const cmd =
    process.platform === "win32" ? `start "" "${url}"` : process.platform === "darwin" ? `open "${url}"` : `xdg-open "${url}"`;
  exec(cmd, () => {});
}

function listen(port) {
  server.once("error", (err) => {
    if (err.code === "EADDRINUSE" && port < START_PORT + 20) listen(port + 1);
    else {
      console.error("Không mở được server:", err.message);
      process.exit(1);
    }
  });
  server.listen(port, HOST, async () => {
    await ensureSeedProfile().catch((err) => console.error("Seed profile error:", err));
    const url = `http://localhost:${port}`;
    console.log("");
    console.log("  🎄 Cây thông đang chạy tại: " + url);
    console.log("  Bấm nút ⚙ trên trang để quản lý mật khẩu, ảnh, nhạc, lời chúc.");
    console.log("  Đóng cửa sổ này (hoặc Ctrl+C) để tắt.");
    console.log("");
    openBrowser(url);
  });
}

listen(START_PORT);
