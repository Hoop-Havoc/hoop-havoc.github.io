// Hoop Havoc v198: asks Claude whether a username is fit to show publicly.
// Deploy in Supabase: Edge Functions > Deploy a new function > Via editor, name it hh-name, paste this file, Deploy.
// Then in the function's Details turn "Verify JWT" OFF (this function checks callers itself), and under
// Edge Functions > Secrets add ANTHROPIC_API_KEY. Needs supabase/username-moderation.sql to have run.
//
// Called two ways:
//   by the game, with the player's sign-in token:  POST { name }  -> { ok, why? }
//   by the database (pg_net), with x-hh-secret:     POST { name }  -> { ok }
// Each name is judged once; the answer is stored in public.name_checks and a name turned down is removed everywhere.
import Anthropic from "npm:@anthropic-ai/sdk";
import { createClient } from "npm:@supabase/supabase-js@2";

const MODEL = "claude-opus-5-5";
const PER_HOUR = 20;   // new names one player may have judged per hour

const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!, { auth: { persistSession: false } });
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-hh-secret",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};
const reply = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

const SYSTEM = `You check usernames for Hoop Havoc, a casual online basketball game whose players include kids and teens.
Each username is shown publicly on a leaderboard, in a who's-online list and in a lobby chat.
Turn a username down if it is, contains, or is an obvious attempt to spell (with leetspeak, misspelling, extra or missing letters, reversed words, split words or sound-alikes):
- a curse word or crude insult
- a slur or anything hateful about race, ethnicity, religion, nationality, gender, sexuality or disability
- anything sexual, about genitals, or about bodily functions in a crude way
- a reference to drugs, self-harm, suicide, violence against people, terrorism, Nazis or other hate groups (including number codes such as 1488)
- harassment of a person, or a real person's full name used to mock them
- an impersonation of staff (admin, moderator, Hoop Havoc official and similar)
Allow ordinary names, nicknames, gamer tags, sports references and words that only look like a bad word by accident (Scunthorpe, Peacock, Cassandra, Dickens).
When in doubt about a deliberate disguise of a bad word, turn it down.`;

async function judge(name: string): Promise<{ ok: boolean; why: string } | null> {
  const key = Deno.env.get("ANTHROPIC_API_KEY");
  if (!key) return null;
  const client = new Anthropic({ apiKey: key });
  try {
    const res = await client.beta.messages.create({
      model: MODEL,
      max_tokens: 2000,
      betas: ["server-side-fallback-2026-07-01"],
      fallbacks: "default",
      output_config: {
        effort: "low",
        format: {
          type: "json_schema",
          schema: {
            type: "object",
            properties: { allowed: { type: "boolean" }, reason: { type: "string" } },
            required: ["allowed", "reason"],
            additionalProperties: false,
          },
        },
      },
      system: SYSTEM,
      messages: [{ role: "user", content: `Username: ${JSON.stringify(name)}` }],
    });
    if (res.stop_reason === "refusal") return { ok: false, why: "declined by the model" };
    const text = res.content.filter((b) => b.type === "text").map((b) => b.text).join("");
    const j = JSON.parse(text);
    return { ok: !!j.allowed, why: String(j.reason || "").slice(0, 200) };
  } catch (e) {
    console.error("judge failed", e instanceof Anthropic.APIError ? `${e.status} ${e.message}` : e);
    return null;   // the name stays as it is; it is asked about again later
  }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return reply({ error: "POST only" }, 405);
  let name = "";
  try { name = String((await req.json()).name || "").trim(); } catch { return reply({ error: "bad request" }, 400); }
  if (!/^[A-Za-z0-9_]{3,16}$/.test(name)) return reply({ ok: false, why: "Usernames are 3 to 16 letters, numbers or underscores." });

  // who is asking: the database (shared secret) or a signed-in player (guest or account)
  let uid: string | null = null;
  const secret = req.headers.get("x-hh-secret");
  if (secret) {
    const { data } = await db.from("hh_config").select("v").eq("k", "name_secret").maybeSingle();
    if (!data || data.v !== secret) return reply({ error: "forbidden" }, 403);
  } else {
    const tok = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
    const { data, error } = tok ? await db.auth.getUser(tok) : { data: null, error: true };
    if (error || !data?.user) return reply({ error: "sign in first" }, 401);
    uid = data.user.id;
  }

  // the word list first (no AI needed)
  const { data: allowed } = await db.rpc("hh_name_ok", { n: name });
  if (allowed === false) return reply({ ok: false, why: "That username isn't allowed." });

  const lower = name.toLowerCase();
  const { data: row } = await db.from("name_checks").select("ok, why").eq("name", lower).maybeSingle();
  if (row && row.ok !== null) return reply({ ok: row.ok });

  if (uid) {   // a player can't run up the AI bill by trying hundreds of names
    const since = new Date(Date.now() - 3600_000).toISOString();
    const { count } = await db.from("name_checks").select("name", { count: "exact", head: true }).eq("asked_by", uid).gte("asked_at", since);
    if ((count || 0) >= PER_HOUR) return reply({ ok: false, why: "Too many new names in a short time. Try again in an hour." });
    if (!row) await db.from("name_checks").insert({ name: lower, asked_by: uid });
  }

  const v = await judge(name);
  if (!v) return reply({ ok: true, pending: true });
  await db.rpc("hh_name_verdict", { n: name, ok: v.ok, why: v.why });
  return reply({ ok: v.ok });
});
