export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== "/pqinfo") {
      return new Response("Use /pqinfo\n", { status: 404 });
    }
    const origin = await env.GO_ORIGIN.fetch("https://localhost:18443/pqinfo");
    if (!origin.ok) {
      return new Response("Go origin returned " + origin.status + "\n", { status: 502 });
    }
    const group = origin.headers.get("X-PQ-Group") || "unknown";
    const pq = origin.headers.get("X-PQ-Post-Quantum") === "true";
    return Response.json({
      originGroup: group,
      originPostQuantumKeyExchange: pq,
      scope: "workerd to Go origin only; local client to workerd is HTTP",
    }, { status: pq || url.searchParams.get("require-pq") !== "1" ? 200 : 502 });
  },
};
