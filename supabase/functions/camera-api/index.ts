// 施工照片定位回傳後端 API
// 部署：Supabase Dashboard → Edge Functions → New function，名稱 camera-api，
// 貼上本檔部署；或 supabase functions deploy camera-api。
// SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY 由平台自動注入，不要寫死。
//
// 安全模型（沿用缺失改善 vendor-api 已驗證模式）：
// 工班不登入（anon），RLS 不給 anon 任何 table/storage 權限；
// 本函式驗證廠商 token（DB 只存 SHA-256 hash）後，才以 service role
// 寫入該廠商的施工照片。管理查詢需機關管理員登入 JWT＋profiles role=admin。
//
// Google Drive 同步（可插拔）：設定 secrets DRIVE_RECEIVER_URL 與
// DRIVE_RECEIVER_SECRET 後，submit 成功會把原檔 POST 給 Apps Script 接收端
// （drive-receiver.gs），存入 Max 的雲端硬碟「施工照片／廠商／日期」。
// 未設定時照片仍存私人 bucket，drive_status='disabled'，之後可在管理頁補同步。
import { createClient } from "jsr:@supabase/supabase-js@2";

const BUCKET = "construction-photos";
const CATEGORIES = ["一般維護", "排水改善", "路容改善"];
const SLUG: Record<string, string> = {
  "一般維護": "general",
  "排水改善": "drainage",
  "路容改善": "road",
};
// 部署前端的網址（manifest start_url/scope/icons 用）；部署時依實際路徑調整。
const APP_BASE = Deno.env.get("CAMERA_APP_BASE") ??
  "https://tvgbw42rjk-coder.github.io/construction-camera/";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};
// 伺服器錯誤只記 action＋錯誤訊息，絕不記 token／手機／secret，
// 讓 Supabase Logs 看得到 500 的真正原因（前端也會顯示給工班看）。
function logServerError(action: string, message: unknown) {
  console.error("[camera-api] action=" + action + " error=" +
    String((message as Error)?.message ?? message).slice(0, 500));
}
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...cors, "Content-Type": "application/json" },
  });

async function sha256Hex(text: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// 台灣日期（UTC+8）YYYY-MM-DD，分類資料夾用
function taiwanDate(d: Date): string {
  return new Date(d.getTime() + 8 * 3600 * 1000).toISOString().slice(0, 10);
}
function taiwanTime(d: Date): string {
  return new Date(d.getTime() + 8 * 3600 * 1000).toISOString().slice(11, 19).replace(/:/g, "");
}

type Sb = ReturnType<typeof createClient>;

// 定位精度上限（後台設定，預設 20 公尺）。設定表尚未建立（SQL 未跑）
// 或讀取失敗時回退預設值，不讓 whoami/拍照流程因設定表缺失而中斷。
const DEFAULT_GPS_ACCURACY_LIMIT_M = 20;
async function getGpsAccuracyLimit(
  sb: Sb,
): Promise<{ limit: number; ready: boolean }> {
  const { data, error } = await sb.from("construction_camera_settings")
    .select("gps_accuracy_limit_m").eq("id", 1).maybeSingle();
  if (error) {
    logServerError("settings_get", error.message);
    return { limit: DEFAULT_GPS_ACCURACY_LIMIT_M, ready: false };
  }
  const n = Number(data?.gps_accuracy_limit_m);
  return {
    limit: isFinite(n) && n > 0 && n <= 1000 ? n : DEFAULT_GPS_ACCURACY_LIMIT_M,
    ready: true,
  };
}

async function verifyVendorToken(
  sb: Sb,
  token: string,
  action = "verify_token",
): Promise<{ category: string } | { error: string; status: number }> {
  if (!token) return { error: "missing token", status: 401 };
  const { data: link, error } = await sb
    .from("vendor_links")
    .select("category")
    .eq("token_hash", await sha256Hex(token))
    .is("revoked_at", null)
    .maybeSingle();
  if (error) {
    logServerError(action, error.message);
    return { error: "server: " + error.message, status: 500 };
  }
  if (!link || !CATEGORIES.includes(link.category)) {
    return { error: "連結無效或已停用", status: 401 };
  }
  return { category: link.category as string };
}

// 拍攝者身分：工班第一次填姓名＋手機，之後每張照片自動帶入。
// 手機號碼是個人資料：只存索引、只給機關管理頁，不寫 log。
function parsePhotographer(
  body: Record<string, unknown>,
): { name: string; phone: string } | { error: string } {
  const name = String(body.photographer_name ?? "")
    .replace(/[\u0000-\u001f\u007f]/g, "").trim();
  const phone = String(body.photographer_phone ?? "").replace(/[\s-]/g, "");
  if (!name || name.length > 30) return { error: "拍攝者姓名不正確" };
  if (!/^09\d{8}$/.test(phone)) return { error: "拍攝者手機號碼不正確" };
  return { name, phone };
}
function sanitizeFilenamePart(s: string): string {
  return s.replace(/[\\/:*?"<>|\u0000-\u001f\u007f]/g, "_").trim().slice(0, 30) || "未填姓名";
}

function parseCapturedAt(v: unknown): Date | null {
  const d = new Date(String(v ?? ""));
  if (isNaN(d.getTime())) return null;
  if (d.getTime() > Date.now() + 24 * 3600 * 1000) return null; // 未來超過一天不合理
  return d;
}

function base64Encode(bytes: Uint8Array): string {
  let s = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    s += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(s);
}

function driveFilename(row: Record<string, unknown>): string {
  const captured = new Date(row.captured_at as string);
  const ext = String(row.storage_path).split(".").pop() || "jpg";
  return taiwanTime(captured) + "_" +
    sanitizeFilenamePart(String(row.photographer_name ?? "")) + "_" +
    String(row.hash).slice(0, 8) + "." + ext;
}

// 呼叫 Drive 接收端（delete / exists）。未設定回 null；失敗丟錯，呼叫端決定不刪。
async function driveReceiver(payload: Record<string, unknown>): Promise<Record<string, unknown> | null> {
  const url = Deno.env.get("DRIVE_RECEIVER_URL");
  const secret = Deno.env.get("DRIVE_RECEIVER_SECRET");
  if (!url || !secret) return null;
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ secret, ...payload }),
    redirect: "follow",
  });
  const d = await r.json().catch(() => ({}));
  if (!r.ok || !d.ok) throw new Error(d.error || ("Drive 接收端回應 " + r.status));
  return d;
}

function driveItem(row: Record<string, unknown>): Record<string, unknown> {
  return {
    fileId: row.drive_file_id ?? null,
    category: row.category,
    date: row.capture_date,
    filename: driveFilename(row),
  };
}

// 把原檔同步到 Google Drive（Apps Script 接收端）。失敗只記錄狀態，不擋上傳。
async function syncToDrive(sb: Sb, row: Record<string, unknown>): Promise<string> {
  const url = Deno.env.get("DRIVE_RECEIVER_URL");
  const secret = Deno.env.get("DRIVE_RECEIVER_SECRET");
  if (!url || !secret) {
    await sb.from("construction_photos")
      .update({ drive_status: "disabled" }).eq("id", row.id);
    return "disabled";
  }
  try {
    const { data: file, error } = await sb.storage.from(BUCKET)
      .download(row.storage_path as string);
    if (error || !file) throw new Error(error?.message ?? "原檔讀取失敗");
    const bytes = new Uint8Array(await file.arrayBuffer());
    const ext = String(row.storage_path).split(".").pop() || "jpg";
    const filename = driveFilename(row);
    const r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        secret,
        category: row.category,
        date: row.capture_date,
        filename,
        photo_base64: base64Encode(bytes),
        mime: ext === "heic" ? "image/heic" : ext === "png" ? "image/png" : "image/jpeg",
        lat: row.lat, lng: row.lng,
        photographer_name: row.photographer_name ?? null,
        captured_at: row.captured_at,
        hash: row.hash,
      }),
      redirect: "follow",
    });
    const d = await r.json().catch(() => ({}));
    if (!r.ok || !d.ok) throw new Error(d.error || ("Drive 接收端回應 " + r.status));
    await sb.from("construction_photos").update({
      drive_status: "synced",
      drive_file_id: d.fileId ?? null,
      drive_error: null,
    }).eq("id", row.id);
    return "synced";
  } catch (e) {
    logServerError("drive_sync", e);
    await sb.from("construction_photos").update({
      drive_status: "failed",
      drive_error: String((e as Error).message ?? e).slice(0, 500),
    }).eq("id", row.id);
    return "failed";
  }
}

Deno.serve(async (req) => {
  const logCtx = { action: req.method === "GET" ? "manifest" : "unknown" };
  try {
    return await handleRequest(req, logCtx);
  } catch (e) {
    logServerError(logCtx.action, e);
    const msg = String((e as Error)?.message ?? e).slice(0, 500);
    return json({ error: "server: " + msg }, 500);
  }
});

async function handleRequest(
  req: Request,
  logCtx: { action: string },
): Promise<Response> {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });

  const sb = createClient(
    Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ??
      Deno.env.get("SUPABASE_SECRET_KEY") ??
      Deno.env.get("SERVICE_ROLE_KEY")!,
  );

  // 桌面圖示 manifest：start_url 帶廠商 token，安裝後點圖示直接進拍照畫面。
  if (req.method === "GET") {
    const url = new URL(req.url);
    if (url.searchParams.get("action") !== "manifest") {
      return json({ error: "method not allowed" }, 405);
    }
    const v = await verifyVendorToken(sb, url.searchParams.get("v") ?? "", "manifest");
    if ("error" in v) return json({ error: v.error }, v.status);
    const token = url.searchParams.get("v") ?? "";
    const manifest = {
      name: "施工拍照",
      short_name: "施工拍照",
      lang: "zh-Hant",
      display: "standalone",
      start_url: APP_BASE + "?v=" + encodeURIComponent(token),
      scope: APP_BASE,
      theme_color: "#14406b",
      background_color: "#0b1520",
      icons: [
        { src: APP_BASE + "icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
        { src: APP_BASE + "icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
        { src: APP_BASE + "icon-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
      ],
    };
    return new Response(JSON.stringify(manifest), {
      headers: { ...cors, "Content-Type": "application/manifest+json" },
    });
  }
  if (req.method !== "POST") return json({ error: "method not allowed" }, 405);

  let body: Record<string, unknown>;
  try {
    body = await req.json();
  } catch {
    return json({ error: "invalid json" }, 400);
  }
  const action = String(body.action ?? "");
  logCtx.action = action || "unknown";

  // ===== 管理端（機關管理員登入 JWT）=====
  if (action === "admin_list" || action === "admin_drive_sync" ||
      action === "admin_delete" ||
      action === "admin_settings_get" || action === "admin_settings_set") {
    const auth = req.headers.get("Authorization") ?? "";
    const jwt = auth.replace(/^Bearer\s+/i, "");
    if (!jwt) return json({ error: "請先登入" }, 401);
    const { data: userData, error: userErr } = await sb.auth.getUser(jwt);
    if (userErr || !userData?.user) return json({ error: "登入已失效，請重新登入" }, 401);
    const { data: profile, error: profileErr } = await sb.from("profiles")
      .select("role").eq("id", userData.user.id).maybeSingle();
    if (profileErr) {
      logServerError(action, profileErr.message);
      return json({ error: "server: " + profileErr.message }, 500);
    }
    if (!profile || profile.role !== "admin") {
      return json({ error: "只有機關管理員能查看施工照片" }, 403);
    }

    if (action === "admin_settings_get") {
      const s = await getGpsAccuracyLimit(sb);
      return json({ gps_accuracy_limit_m: s.limit, settings_ready: s.ready });
    }
    if (action === "admin_settings_set") {
      const n = Number(body.gps_accuracy_limit_m);
      if (!isFinite(n) || n < 1 || n > 1000) {
        return json({ error: "定位精度上限請填 1～1000 之間的公尺數" }, 400);
      }
      const { error } = await sb.from("construction_camera_settings").upsert({
        id: 1,
        gps_accuracy_limit_m: n,
        updated_at: new Date().toISOString(),
        updated_by: userData.user.id,
      });
      if (error) {
        logServerError(action, error.message);
        return json({ error: "儲存失敗，請先執行 camera_settings.sql 建立設定表" }, 500);
      }
      return json({ ok: true, gps_accuracy_limit_m: n, settings_ready: true });
    }
    if (action === "admin_drive_sync") {
      const id = String(body.id ?? "");
      const { data: row, error: rowErr } = await sb.from("construction_photos")
        .select("*").eq("id", id).maybeSingle();
      if (rowErr) {
        logServerError(action, rowErr.message);
        return json({ error: "server: " + rowErr.message }, 500);
      }
      if (!row) return json({ error: "找不到這張照片" }, 404);
      const status = await syncToDrive(sb, row);
      if (status === "disabled") {
        return json({ error: "Google Drive 接收端尚未設定（見部署文件）" }, 409);
      }
      if (status === "failed") return json({ error: "同步失敗，請稍後再試" }, 502);
      return json({ ok: true, drive_status: status });
    }

    if (action === "admin_delete") {
      const id = String(body.id ?? "");
      if (!id) return json({ error: "缺少照片編號" }, 400);
      const { data: row, error: rowErr } = await sb.from("construction_photos")
        .select("*").eq("id", id).maybeSingle();
      if (rowErr) {
        logServerError(action, rowErr.message);
        return json({ error: "server: " + rowErr.message }, 500);
      }
      if (!row) return json({ error: "找不到這張照片" }, 404);
      // 雙向同步：已同步的先刪 Drive 檔案，失敗就整筆不刪、可重試。
      if (row.drive_status === "synced" || row.drive_file_id) {
        try {
          const d = await driveReceiver({ action: "delete", ...driveItem(row) });
          if (!d) return json({ error: "Google Drive 接收端尚未設定，無法同步刪除" }, 409);
        } catch (e) {
          logServerError(action, e);
          return json({ error: "刪除雲端檔案失敗，請稍後再試" }, 502);
        }
      }
      const paths = [row.storage_path, row.thumb_path].filter(Boolean);
      if (paths.length) {
        const { error: rmErr } = await sb.storage.from(BUCKET).remove(paths);
        if (rmErr) {
          logServerError(action, rmErr.message);
          return json({ error: "刪除檔案失敗：" + rmErr.message }, 500);
        }
      }
      const { error: delErr } = await sb.from("construction_photos")
        .delete().eq("id", id);
      if (delErr) {
        logServerError(action, delErr.message);
        return json({ error: "刪除記錄失敗：" + delErr.message }, 500);
      }
      return json({ ok: true, drive_deleted: row.drive_status === "synced" });
    }

    // admin_list：依廠商／日期篩選（分類只有這兩層）
    let q = sb.from("construction_photos").select("*")
      .order("captured_at", { ascending: false }).limit(500);
    const category = String(body.category ?? "");
    if (category) {
      if (!CATEGORIES.includes(category)) return json({ error: "廠商類別不正確" }, 400);
      q = q.eq("category", category);
    }
    const date = String(body.date ?? "");
    if (date) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return json({ error: "日期不正確" }, 400);
      q = q.eq("capture_date", date);
    }
    const search = String(body.q ?? "").replace(/[,()%_*\\]/g, "").trim().slice(0, 30);
    if (search) {
      q = q.or(
        "photographer_name.ilike.%" + search + "%,photographer_phone.ilike.%" + search + "%",
      );
    }
    const { data: rows, error } = await q;
    if (error) {
      logServerError(action, error.message);
      return json({ error: error.message }, 500);
    }
    // 雙向同步：已同步但 Drive 檔案已被手動刪除的，清掉記錄與原檔。
    // 接收端連不上時不刪任何東西；未同步／失敗的保留。
    let liveRows = rows ?? [];
    let reconciledDeleted = 0;
    const syncedRows = liveRows.filter((r) => r.drive_status === "synced");
    if (syncedRows.length) {
      try {
        const d = await driveReceiver({
          action: "exists",
          items: syncedRows.map((r) => driveItem(r)),
        });
        if (d && Array.isArray(d.exists)) {
          const missing = syncedRows.filter((_, i) => d.exists[i] === false);
          for (const r of missing) {
            const ps = [r.storage_path, r.thumb_path].filter(Boolean);
            if (ps.length) await sb.storage.from(BUCKET).remove(ps);
            await sb.from("construction_photos").delete().eq("id", r.id);
          }
          if (missing.length) {
            const gone = new Set(missing.map((r) => r.id));
            liveRows = liveRows.filter((r) => !gone.has(r.id));
            reconciledDeleted = missing.length;
          }
        }
      } catch (e) {
        logServerError(action, e);
      }
    }
    const paths = [...new Set(liveRows.flatMap((r) =>
      [r.thumb_path, r.storage_path].filter(Boolean)))];
    const urls: Record<string, string> = {};
    if (paths.length) {
      const { data: signed } = await sb.storage.from(BUCKET)
        .createSignedUrls(paths, 60 * 60 * 8);
      (signed ?? []).forEach((s, i) => {
        if (s.signedUrl) urls[paths[i]] = s.signedUrl;
      });
    }
    const photos = liveRows.map((r) => ({
      id: r.id, category: r.category, captured_at: r.captured_at,
      capture_date: r.capture_date, received_at: r.received_at,
      lat: r.lat, lng: r.lng, accuracy_m: r.accuracy_m,
      drive_status: r.drive_status, source: r.source, has_exif: r.has_exif,
      photographer_name: r.photographer_name ?? null,
      photographer_phone: r.photographer_phone ?? null,
      thumb_url: r.thumb_path ? (urls[r.thumb_path] ?? null) : null,
      original_url: urls[r.storage_path] ?? null,
    }));
    return json({ photos, reconciled_deleted: reconciledDeleted });
  }

  // ===== 工班端（廠商 token）=====
  const v = await verifyVendorToken(sb, String(body.token ?? ""), action);
  if ("error" in v) return json({ error: v.error }, v.status);
  const category = v.category;

  if (action === "whoami") {
    const s = await getGpsAccuracyLimit(sb);
    return json({ category, gps_accuracy_limit_m: s.limit });
  }

  if (action === "upload_url" || action === "submit") {
    const hash = String(body.hash ?? "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(hash)) return json({ error: "照片雜湊不正確" }, 400);
    const captured = parseCapturedAt(body.captured_at);
    if (!captured) return json({ error: "拍照時間不正確" }, 400);
    const captureDate = taiwanDate(captured);
    const ext = ["jpg", "heic", "png"].includes(String(body.ext ?? "jpg"))
      ? String(body.ext ?? "jpg") : "jpg";
    const path = SLUG[category] + "/" + captureDate + "/" + hash + "." + ext;

    // 重複照片（同 hash 已登記）直接擋下，不分廠商
    const { data: existing, error: dupErr } = await sb.from("construction_photos")
      .select("id").eq("hash", hash).maybeSingle();
    if (dupErr) {
      logServerError(action, dupErr.message);
      return json({ error: "server: " + dupErr.message }, 500);
    }
    if (existing) {
      return json({ error: "這張照片已上傳過，不重複上傳", duplicate: true }, 409);
    }

    if (action === "upload_url") {
      const { data, error } = await sb.storage.from(BUCKET)
        .createSignedUploadUrl(path, { upsert: true });
      if (error) {
        logServerError(action, error.message);
        return json({ error: error.message }, 500);
      }
      return json({ path, signed_url: data.signedUrl, upload_token: data.token });
    }

    // submit：路徑必須與後端推算一致，避免冒用他人路徑
    if (String(body.path ?? "") !== path) {
      return json({ error: "照片路徑不正確" }, 400);
    }
    // 確認原檔真的已上傳到 bucket
    const folder = SLUG[category] + "/" + captureDate;
    const { data: listed, error: listErr } = await sb.storage.from(BUCKET)
      .list(folder, { search: hash + "." + ext, limit: 10 });
    if (listErr) {
      logServerError(action, listErr.message);
      return json({ error: listErr.message }, 500);
    }
    const obj = (listed ?? []).find((o) => o.name === hash + "." + ext);
    if (!obj) return json({ error: "照片尚未上傳完成，請重新上傳" }, 400);

    // 縮圖（選填，小圖 base64）
    let thumbPath: string | null = null;
    const thumbB64 = typeof body.thumb_base64 === "string" ? body.thumb_base64 : "";
    if (thumbB64 && thumbB64.length <= 300000) {
      try {
        const bytes = Uint8Array.from(atob(thumbB64), (c) => c.charCodeAt(0));
        thumbPath = "thumbs/" + hash + ".jpg";
        const { error: tErr } = await sb.storage.from(BUCKET)
          .upload(thumbPath, bytes, { contentType: "image/jpeg", upsert: true });
        if (tErr) { logServerError(action, "thumb upload: " + tErr.message); thumbPath = null; }
      } catch {
        thumbPath = null;
      }
    }

    const who = parsePhotographer(body);
    if ("error" in who) return json({ error: who.error }, 400);
    const numOrNull = (x: unknown) => {
      const n = Number(x);
      return x == null || x === "" || !isFinite(n) ? null : n;
    };
    const lat = numOrNull(body.lat), lng = numOrNull(body.lng);
    const { data: row, error: insErr } = await sb.from("construction_photos")
      .insert({
        category,
        hash,
        storage_path: path,
        thumb_path: thumbPath,
        captured_at: captured.toISOString(),
        capture_date: captureDate,
        lat: lat != null && lng != null ? lat : null,
        lng: lat != null && lng != null ? lng : null,
        accuracy_m: numOrNull(body.accuracy_m),
        width: numOrNull(body.width),
        height: numOrNull(body.height),
        size_bytes: obj.metadata?.size ?? numOrNull(body.size_bytes),
        source: body.source === "camera" ? "camera" : "album",
        has_exif: body.has_exif === true,
        photographer_name: who.name,
        photographer_phone: who.phone,
        drive_status: "pending",
      })
      .select("*").single();
    if (insErr) {
      const dup = /duplicate|unique/i.test(insErr.message);
      if (!dup) logServerError(action, insErr.message);
      return json({
        error: dup ? "這張照片已上傳過，不重複上傳" : insErr.message,
        duplicate: dup,
      }, dup ? 409 : 500);
    }

    const driveStatus = await syncToDrive(sb, row);
    return json({ ok: true, id: row.id, category, capture_date: captureDate, drive_status: driveStatus });
  }

  return json({ error: "unknown action" }, 400);
}
