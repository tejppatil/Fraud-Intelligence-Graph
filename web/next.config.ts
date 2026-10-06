import type { NextConfig } from "next";

/** The FastAPI backend. Override with FIG_API_URL when it is not local. */
const API = process.env.FIG_API_URL ?? "http://127.0.0.1:8642";

/* Hosts other than `localhost` that may load dev-server scripts. Without this,
   opening the workbench at 127.0.0.1 or from another device on the network
   blocks the client bundle: the page renders but never hydrates, and the
   sign-in form falls back to a plain HTML submit that never reaches the API.
   dev.py passes the machine's LAN address in FIG_LAN_HOST. */
const devOrigins = ["127.0.0.1", process.env.FIG_LAN_HOST].filter(
  (h): h is string => Boolean(h),
);

const nextConfig: NextConfig = {
  allowedDevOrigins: devOrigins,
  /* Proxy /api to the Python backend so the browser sees a single origin.
     This keeps credentials same-origin in development and means the client
     needs no knowledge of where the API lives. */
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${API}/api/:path*` }];
  },
};

export default nextConfig;
