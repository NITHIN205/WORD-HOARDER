/* api.js — thin wrapper around fetch() for the WordHoard backend.
   The session lives in an HttpOnly cookie, so no token is handled in JS. */
"use strict";

class ApiError extends Error {
  constructor(status, message, body) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

const Api = {
  onUnauthorized: null,

  async request(method, path, body) {
    const opts = { method, headers: {}, credentials: "same-origin" };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    let res;
    try {
      res = await fetch(path, opts);
    } catch (e) {
      throw new ApiError(0, "Can't reach the WordHoard server. Is uvicorn running?");
    }
    if (res.status === 204) return null;
    let data = null;
    const text = await res.text();
    try { data = text ? JSON.parse(text) : null; } catch { data = text; }
    if (!res.ok) {
      const msg = Api.message(data) || `Request failed (${res.status})`;
      if (res.status === 401 && !path.startsWith("/api/auth/") && Api.onUnauthorized) Api.onUnauthorized(msg);
      throw new ApiError(res.status, msg, data);
    }
    return data;
  },

  message(data) {
    if (!data) return "";
    if (typeof data === "string") return data;
    const d = data.detail;
    if (typeof d === "string") return d;
    if (d && typeof d === "object" && !Array.isArray(d) && d.message) return d.message;
    if (Array.isArray(d) && d.length) {
      // FastAPI validation errors → readable text
      return d.map((e) => {
        const field = (e.loc || []).filter((x) => x !== "body").join(".");
        const msg = (e.msg || "").replace(/^Value error, /, "");
        return field ? `${field.replace(/_/g, " ")}: ${msg}` : msg;
      }).join(" · ");
    }
    return "";
  },

  get: (p) => Api.request("GET", p),
  post: (p, b) => Api.request("POST", p, b ?? {}),
  put: (p, b) => Api.request("PUT", p, b),
  patch: (p, b) => Api.request("PATCH", p, b),
  del: (p) => Api.request("DELETE", p),

  qs(params) {
    const q = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== "" && v !== false) q.set(k, v);
    });
    const s = q.toString();
    return s ? `?${s}` : "";
  },
};

window.Api = Api;
window.ApiError = ApiError;
