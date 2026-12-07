export function isInstallDNSFailure(message = "") {
  const text = String(message || "");
  if (!text) return false;
  return (
    text.includes("APT 无法解析下载服务器域名") ||
    text.includes("加密 DNS") ||
    /No address associated with hostname|Something wicked happened resolving|Could not resolve host|Temporary failure resolving|Guest DNS could not resolve/i.test(text)
  );
}

export function cleanFallbackLines(lines) {
  if (!Array.isArray(lines)) return [];
  const seen = new Set();
  const out = [];
  for (const raw of lines) {
    const item = String(raw || "").trim();
    if (item && !seen.has(item)) {
      seen.add(item);
      out.push(item);
    }
  }
  return out;
}

export function dnsHostSummary(raw = "") {
  const text = String(raw || "").trim();
  if (!text) return "";
  try {
    return new URL(text).host;
  } catch {
    return text.replace(/^(?:https?|tls):\/\//i, "").split(/[/?#]/)[0];
  }
}

export function dnsEndpointStatusText(endpoint, tr) {
  if (!endpoint) return "";
  if (endpoint.status === "ok") {
    const address = Array.isArray(endpoint.addresses) && endpoint.addresses.length > 0 ? endpoint.addresses[0] : "";
    return tr("可用 · {0}", address);
  }
  if (endpoint.status === "connection") {
    if (endpoint.detail === "tls") return tr("TLS 握手失败");
    if (endpoint.detail === "interface") return tr("本机网卡无法连接节点");
    if (endpoint.detail === "timeout") return tr("连接超时");
    return tr("连接失败");
  }
  if (endpoint.status === "response") {
    return tr("返回错误 · {0}", endpoint.detail || "ERROR");
  }
  if (endpoint.status === "no_address") {
    return tr("未返回可用地址");
  }
  return tr("连接失败");
}

export function dnsDraftEqual(a, b) {
  if (!a || !b) return true;
  if ((a.dns_url || "").trim() !== (b.dns_url || "").trim()) return false;
  if (Boolean(a.dns_public_fallback) !== Boolean(b.dns_public_fallback)) return false;
  const fa = cleanFallbackLines(a.dns_fallback_urls);
  const fb = cleanFallbackLines(b.dns_fallback_urls);
  return fa.length === fb.length && fa.every((value, i) => value === fb[i]);
}

export function buildSettingsPayload(saved, draft) {
  return {
    ...saved,
    dns_url: (draft.dns_url || "").trim(),
    dns_fallback_urls: cleanFallbackLines(draft.dns_fallback_urls),
    dns_public_fallback: Boolean(draft.dns_public_fallback),
  };
}

// A preset only edits the draft. Saving and testing remain explicit actions.
export const dnsPresets = [
  ["Quad9", "https://9.9.9.9/dns-query"],
  ["Quad9", "https://149.112.112.112/dns-query"],
  ["AdGuard DNS", "https://dns.adguard-dns.com/dns-query"],
  ["OpenDNS", "https://doh.opendns.com/dns-query"],
];

export function showAlternativeDNSHint(result) {
  if (!result || result.ok || result.node_failure) return false;
  const endpoints = result.endpoints || [];
  if (!endpoints.every(e => e.status === "connection" && e.detail === "tls")) return false;
  const hosts = endpoints.map(e => e.host);
  return hosts.some(h => ["1.1.1.1", "cloudflare-dns.com"].includes(h)) &&
    hosts.some(h => ["8.8.8.8", "dns.google"].includes(h));
}
