/** @type {import('next').NextConfig} */
const nextConfig = {
  output: "standalone",
  images: {
    unoptimized: true,
  },
  // Parts of a page that have an address of their own now. The rest of the query stays.
  // Not permanent, so that a browser does not keep them after a downgrade.
  async redirects() {
    return [
      { source: "/correlation", has: [{ type: "query", key: "tab", value: "groups" }], destination: "/correlation/groups", permanent: false },
      { source: "/config", has: [{ type: "query", key: "tab", value: "settings" }], destination: "/admin", permanent: false },
    ]
  },
}

export default nextConfig
