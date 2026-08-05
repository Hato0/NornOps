/** @type {import('next').NextConfig} */
const internalApi =
  process.env.INTERNAL_API_URL?.replace(/\/$/, "") ||
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") ||
  "http://localhost:8000";

const nextConfig = {
  output: "standalone",
  // Browser calls same-origin paths; Next proxies to the FastAPI service.
  async rewrites() {
    return [
      { source: "/auth/:path*", destination: `${internalApi}/auth/:path*` },
      { source: "/v1/:path*", destination: `${internalApi}/v1/:path*` },
      { source: "/orgs/:path*", destination: `${internalApi}/orgs/:path*` },
      { source: "/health", destination: `${internalApi}/health` },
    ];
  },
};

export default nextConfig;
