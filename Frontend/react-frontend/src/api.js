import { auth } from "./firebase";

export const API_BASE = import.meta.env.VITE_API_URL || "http://localhost:8000";

export function formatApiErrorDetail(errBody, fallback) {
  if (!errBody || typeof errBody !== "object") return fallback;
  if (typeof errBody.detail === "string" && errBody.detail.trim()) {
    return errBody.detail.trim();
  }
  if (Array.isArray(errBody.detail) && errBody.detail.length > 0) {
    const parts = errBody.detail
      .map((item) => {
        if (typeof item === "string") return item.trim();
        if (!item || typeof item !== "object") return "";
        const msg = typeof item.msg === "string" ? item.msg.trim() : "";
        const rawLoc = Array.isArray(item.loc)
          ? item.loc.filter((seg, idx) => !(idx === 0 && ["body", "query", "path"].includes(seg)))
          : [];
        const field = rawLoc.length > 0 ? rawLoc.join(".") : "";
        if (field && msg) return `${field}: ${msg}`;
        return msg || field;
      })
      .filter(Boolean);
    if (parts.length > 0) return parts.join("; ");
  }
  if (typeof errBody.message === "string" && errBody.message.trim()) {
    return errBody.message.trim();
  }
  return fallback;
}

export async function apiFetch(path, options = {}) {
  const fbUser = auth.currentUser;
  const headers = new Headers(options.headers || {});

  if (fbUser) {
    const token = await fbUser.getIdToken();
    headers.set("Authorization", `Bearer ${token}`);
  }

  if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      detail = formatApiErrorDetail(errBody, detail);
    } catch {
      // Keep fallback message when response body is not JSON
    }
    throw new Error(detail);
  }

  return res.json();
}

export async function apiDownloadFile(path, fallbackFilename = "document") {
  const fbUser = auth.currentUser;
  const headers = new Headers();
  if (fbUser) {
    const token = await fbUser.getIdToken();
    headers.set("Authorization", `Bearer ${token}`);
  }
  const res = await fetch(`${API_BASE}${path}`, { headers });
  if (!res.ok) {
    let detail = `Download failed (${res.status})`;
    try {
      const errBody = await res.json();
      detail = errBody.detail || detail;
    } catch {
      // Keep fallback message
    }
    throw new Error(detail);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fallbackFilename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
