/**
 * 施工拍照 — Google Drive 接收端（Google Apps Script）
 *
 * 作用：接收 camera-api POST 來的原檔，存入 Max 的雲端硬碟：
 *   施工照片（根資料夾 ID 見下）／廠商／拍照日期／HHMMSS_拍攝者姓名_hash前8碼.jpg
 *
 * 部署（Max 唯一需要親自授權的一步，詳見 README-部署與授權步驟.md）：
 *   1. 開 https://script.google.com → 新增專案，貼上本檔全部內容。
 *   2. 專案設定 → 指令碼屬性，新增 DRIVE_SECRET = 一組自己編的長密碼
 *      （同一組也要填到 Supabase Edge Function secrets 的 DRIVE_RECEIVER_SECRET）。
 *   3. 部署 → 新增部署作業 → 網頁應用程式：
 *      執行身分「我」、存取權「所有人」。按部署後依畫面授權 Google 帳號。
 *   4. 複製網頁應用程式網址，填到 Supabase secrets 的 DRIVE_RECEIVER_URL。
 *
 * 安全：網址公開但每次請求都驗 DRIVE_SECRET；廠商類別白名單、日期格式、
 * 檔名清理都在這裡再驗一次。工班與廠商不需要 Google 帳號，也看不到雲端硬碟。
 */

// Max 已建立的根資料夾「施工照片」
var ROOT_FOLDER_ID = '1KEOHmOBNK1p33GW9ON6mJ-Jwpsa3V1Fr';
var CATEGORIES = ['一般維護', '排水改善', '路容改善'];

function doGet() {
  return jsonOut({ ok: true, service: 'construction-camera-drive-receiver' });
}

function doPost(e) {
  try {
    var body = JSON.parse((e && e.postData && e.postData.contents) || '{}');
    var secret = PropertiesService.getScriptProperties().getProperty('DRIVE_SECRET');
    if (!secret) return jsonOut({ ok: false, error: 'DRIVE_SECRET 尚未設定' });
    if (body.secret !== secret) return jsonOut({ ok: false, error: 'secret 不正確' });

    // 雙向同步刪除：delete 刪雲端檔案、exists 批次查檔案還在不在。
    if (body.action === 'delete') return driveDelete(body);
    if (body.action === 'exists') return driveExists(body);

    var category = String(body.category || '');
    if (CATEGORIES.indexOf(category) < 0) {
      return jsonOut({ ok: false, error: '廠商類別不正確' });
    }
    var date = String(body.date || '');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return jsonOut({ ok: false, error: '日期不正確' });
    }
    var filename = String(body.filename || '').replace(/[\\/:*?"<>|]/g, '_');
    // 檔名含拍攝者姓名（中文），只擋路徑危險字元與副檔名白名單
    if (filename.length > 120 || !/^[^\\/:*?"<>|]+\.(jpg|heic|png)$/.test(filename)) {
      return jsonOut({ ok: false, error: '檔名不正確' });
    }
    if (!body.photo_base64) return jsonOut({ ok: false, error: '缺少照片資料' });

    var root = DriveApp.getFolderById(ROOT_FOLDER_ID);
    var vendorFolder = getOrCreateFolder(root, category);
    var dateFolder = getOrCreateFolder(vendorFolder, date);

    // 同檔名已存在視為已同步（重試時不重複建檔）
    var existing = dateFolder.getFilesByName(filename);
    if (existing.hasNext()) {
      var f0 = existing.next();
      return jsonOut({ ok: true, duplicate: true, fileId: f0.getId(), url: f0.getUrl() });
    }

    var bytes = Utilities.base64Decode(body.photo_base64);
    var mime = ['image/jpeg','image/heic','image/png'].indexOf(body.mime) >= 0 ? body.mime : 'image/jpeg';
    var blob = Utilities.newBlob(bytes, mime, filename);
    var file = dateFolder.createFile(blob);
    if (body.hash) file.setDescription('SHA-256: ' + body.hash +
      (body.photographer_name ? '\n拍攝者: ' + String(body.photographer_name).slice(0, 30) : '') +
      (body.captured_at ? '\n拍照時間: ' + body.captured_at : '') +
      (body.lat != null && body.lng != null ? '\n座標: ' + body.lat + ', ' + body.lng : ''));
    return jsonOut({ ok: true, fileId: file.getId(), url: file.getUrl() });
  } catch (err) {
    return jsonOut({ ok: false, error: String(err && err.message || err) });
  }
}

function findDriveFile(item) {
  if (item.fileId) {
    try {
      var f = DriveApp.getFileById(String(item.fileId));
      return f.isTrashed() ? null : f;
    } catch (err) { return null; }
  }
  var category = String(item.category || '');
  var date = String(item.date || '');
  var filename = String(item.filename || '');
  if (CATEGORIES.indexOf(category) < 0 || !/^\d{4}-\d{2}-\d{2}$/.test(date) || !filename) return null;
  var root = DriveApp.getFolderById(ROOT_FOLDER_ID);
  var vf = root.getFoldersByName(category);
  if (!vf.hasNext()) return null;
  var df = vf.next().getFoldersByName(date);
  if (!df.hasNext()) return null;
  var files = df.next().getFilesByName(filename);
  while (files.hasNext()) { var f2 = files.next(); if (!f2.isTrashed()) return f2; }
  return null;
}

function driveDelete(body) {
  var f = findDriveFile(body);
  if (!f) return jsonOut({ ok: true, deleted: false, missing: true });
  f.setTrashed(true);
  return jsonOut({ ok: true, deleted: true });
}

function driveExists(body) {
  var items = Array.isArray(body.items) ? body.items.slice(0, 500) : [];
  var exists = items.map(function (item) { return !!findDriveFile(item || {}); });
  return jsonOut({ ok: true, exists: exists });
}

function getOrCreateFolder(parent, name) {
  var it = parent.getFoldersByName(name);
  if (it.hasNext()) return it.next();
  return parent.createFolder(name);
}

function jsonOut(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

/**
 * 第一次部署前可先手動執行一次，觸發 Google 授權並確認根資料夾可存取。
 * 執行後到「施工照片」資料夾應看到三個廠商子資料夾被建好（可留著用）。
 */
function authorizeAndPrepare() {
  var root = DriveApp.getFolderById(ROOT_FOLDER_ID);
  CATEGORIES.forEach(function (c) { getOrCreateFolder(root, c); });
  Logger.log('根資料夾「' + root.getName() + '」可存取，廠商子資料夾已備妥。');
}
