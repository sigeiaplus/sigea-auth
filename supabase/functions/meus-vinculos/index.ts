// Edge Function: vínculos ativos do próprio usuário autenticado.
// perfis_usuarios tem RLS sem policy para o cliente; a leitura é feita
// no servidor com service_role, restrita ao auth_uid da sessão.
// Não abre RLS nem expõe vínculos de terceiros.
import { createClient } from "jsr:@supabase/supabase-js@2";
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  Response.json(body, { status, headers: cors });
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const admin = createClient(Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const token = (req.headers.get("Authorization") ?? "").replace("Bearer ", "");
  if (!token) return json({ erro: "sessão inválida" }, 401);
  const { data: { user }, error: userErr } = await admin.auth.getUser(token);
  if (userErr || !user) return json({ erro: "sessão inválida" }, 401);
  const { data: perfis, error } = await admin.from("perfis_usuarios")
    .select("papel,escola_id").eq("auth_uid", user.id).eq("ativo", true);
  if (error) return json({ erro: "não foi possível ler os vínculos" }, 500);
  const escolaIds = [...new Set((perfis ?? []).map(p => p.escola_id).filter(Boolean))];
  let escolas: { id: string; nome: string }[] = [];
  if (escolaIds.length) {
    const { data } = await admin.from("escolas").select("id,nome").in("id", escolaIds);
    escolas = data ?? [];
  }
  return json({ perfis: perfis ?? [], escolas });
});
