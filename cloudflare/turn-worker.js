// Hoop Havoc relay login Worker (Cloudflare Workers).
// Gives the game a short-lived Cloudflare TURN login. The real key stays here as secrets.
// Secrets to add in the Worker's Settings > Variables and Secrets:
//   TURN_KEY_ID         - the TURN key's ID
//   TURN_KEY_API_TOKEN  - the TURN key's API token
const ALLOWED = [/^https:\/\/hoop-havoc\.github\.io$/, /\.claudeusercontent\.com$/, /^https:\/\/claude\.ai$/];

export default {
  async fetch(req, env) {
    const origin = req.headers.get('Origin') || '';
    const ok = ALLOWED.some(r => r.test(origin));
    const cors = { 'Access-Control-Allow-Origin': ok ? origin : 'null', 'Vary': 'Origin', 'Cache-Control': 'no-store' };
    if (req.method === 'OPTIONS') return new Response(null, { headers: cors });
    if (!ok) return new Response('Not allowed', { status: 403, headers: cors });
    const r = await fetch(`https://rtc.live.cloudflare.com/v1/turn/keys/${env.TURN_KEY_ID}/credentials/generate-ice-servers`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${env.TURN_KEY_API_TOKEN}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ ttl: 14400 }),   // 4 hours
    });
    if (!r.ok) return new Response('Relay unavailable', { status: 502, headers: cors });
    return new Response(await r.text(), { headers: { ...cors, 'Content-Type': 'application/json' } });
  },
};
