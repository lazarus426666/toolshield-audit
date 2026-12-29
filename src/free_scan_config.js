// Shared by the Worker and the API upload script; mirror in wrangler.toml.
export const FREE_SCAN_RATE_LIMIT = {
  name: 'FREE_SCAN_LIMITER',
  type: 'ratelimit',
  namespace_id: '630001',
  simple: { limit: 20, period: 60 }
};
