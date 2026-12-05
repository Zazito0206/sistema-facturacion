export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/api/estado") {
      return Response.json({
        sistema: "Sistema de Facturación",
        estado: "funcionando",
        version: "1.0.0"
      });
    }

    return env.ASSETS.fetch(request);
  }
};
