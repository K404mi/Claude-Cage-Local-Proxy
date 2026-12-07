// Recognize numeric loopback spellings, unspecified addresses, and localhost
// while the user types. The backend also checks host interface addresses.
function classifyLocalListener(server) {
  const host = server.trim().replace(/^\[|\]$/g, "").replace(/\.$/, "").toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost")) return "loopback";
  try {
    const parsed = new URL(`http://${host.includes(":") ? `[${host}]` : host}`).hostname;
    if (/^127\.\d+\.\d+\.\d+$/.test(parsed) || parsed === "[::1]" || /^\[::ffff:7f[0-9a-f]{2}:/.test(parsed)) {
      return "loopback";
    }
    if (parsed === "0.0.0.0" || parsed === "[::]" || parsed === "[::ffff:0:0]") {
      return "unspecified";
    }
    return "";
  } catch {
    return "";
  }
}

export function isLoopbackListener(server) {
  return classifyLocalListener(server) === "loopback";
}

export function isLocalListener(server) {
  return classifyLocalListener(server) !== "";
}
