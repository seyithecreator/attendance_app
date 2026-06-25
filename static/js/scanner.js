const statusEl = document.getElementById("scan-status");
let scanning = true;

function icon(type) {
  const icons = {
    success: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="width:20px;height:20px;flex-shrink:0;margin-top:1px"><polyline points="20 6 9 17 4 12"/></svg>',
    error:   '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" style="width:20px;height:20px;flex-shrink:0;margin-top:1px"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>',
    pending: '<div class="spinner" style="flex-shrink:0;margin-top:2px"></div>',
  };
  return icons[type] || '';
}

function showStatus(type, message) {
  statusEl.innerHTML = `<div class="scan-result ${type}">${icon(type)}<div>${message}</div></div>`;
}

function extractParams(text) {
  try {
    const url = new URL(text);
    return {
      token: url.searchParams.get("token") || "",
      ts:    url.searchParams.get("ts")    || "",
      sig:   url.searchParams.get("sig")   || "",
    };
  } catch {
    return null;
  }
}

async function onScanSuccess(decodedText) {
  if (!scanning) return;
  scanning = false;
  html5QrCode.stop().catch(() => {});

  const params = extractParams(decodedText);
  if (!params || !params.token) {
    showStatus("error", "This doesn't look like a valid attendance QR code. Please scan the correct code.");
    setTimeout(resumeScan, 2500);
    return;
  }

  if (!params.ts || !params.sig) {
    showStatus("error", "QR code is outdated. Please scan the live code on the projector.");
    setTimeout(resumeScan, 2500);
    return;
  }

  showStatus("pending", "Marking attendance…");

  try {
    const resp = await fetch("/api/mark", {
      method:  "POST",
      headers: { "Content-Type": "application/json" },
      body:    JSON.stringify({ token: params.token, ts: params.ts, sig: params.sig }),
    });
    const data = await resp.json();

    if (data.success) {
      statusEl.innerHTML = `
        <div style="text-align:center;padding:1.5rem 0">
          <div style="width:64px;height:64px;border-radius:50%;background:var(--success-light);display:flex;align-items:center;justify-content:center;margin:0 auto 1rem">
            <svg viewBox="0 0 24 24" fill="none" stroke="var(--success)" stroke-width="2.5" style="width:32px;height:32px"><polyline points="20 6 9 17 4 12"/></svg>
          </div>
          <div style="font-weight:700;font-size:1rem;color:var(--success);margin-bottom:.4rem">Attendance Recorded!</div>
          <div style="font-size:.85rem;color:var(--text-muted)">${data.message}</div>
          <div style="font-size:.78rem;color:var(--text-muted);margin-top:.75rem">You may close this page.</div>
        </div>`;
      document.getElementById("reader").style.display = "none";
    } else if (resp.status === 401 && data.redirect) {
      window.location.href = data.redirect;
    } else {
      showStatus(resp.status === 409 ? "error" : "error", data.message);
      if (resp.status !== 409) setTimeout(resumeScan, 3000);
    }
  } catch {
    showStatus("error", "Network error — check your connection and try again.");
    setTimeout(resumeScan, 3000);
  }
}

function resumeScan() {
  scanning = true;
  html5QrCode.start({ facingMode: "environment" }, config, onScanSuccess, null);
}

const config = { fps: 10, qrbox: { width: 260, height: 260 }, aspectRatio: 1 };
const html5QrCode = new Html5Qrcode("reader");

html5QrCode.start({ facingMode: "environment" }, config, onScanSuccess, null).catch(() => {
  showStatus("error", "Camera access denied or unavailable. Please allow camera permissions and reload the page.");
});
