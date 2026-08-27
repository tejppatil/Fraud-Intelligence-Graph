import type { NextConfig } from "next";

/** The FastAPI backend. Override with FIG_API_URL when it is not local. */
const API = process.env.FIG_API_URL ?? "http://127.0.0.1:8642";

const nextConfig: NextConfig = {
  /* Proxy /api to the Python backend so the browser sees a single origin.
     This keeps credentials same-origin in development and means the client
     needs no knowledge of where the API lives. */
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${API}/api/:path*` }];
  },
};

export default nextConfig;
