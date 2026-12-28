// Edge Function CPF -> e-mail (servidor; service_role só aqui).
// Recebe {cpf, senha}; localiza users.cpf e só devolve o e-mail da
// própria conta após conferir a senha: primeiro a senha atual do
// Supabase Auth, depois a legada (transição). Nunca expõe terceiros.
import { createClient } from "jsr:@supabase/supabase-js@2";
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  Response.json(body, { status, headers: cors });
// E-mail de login da conta REALMENTE vinculada (perfil_usuario.auth_uid).
// users.email pode divergir: pessoa ativada com identificador interno
// invisível e e-mail real cadastrado depois em Servidores, com o e-mail
// real preso numa conta Auth antiga sem vínculo. Nesse caso o login por
// CPF precisa resolver para a conta vinculada, não para a antiga.
async function emailDaContaVinculada(admin: any, userId: string): Promise<string | null> {
  const { data: vinculos } = await admin.from("perfil_usuario")
    .select("auth_uid").eq("user_id", userId).eq("ativo", true)
    .not("auth_uid", "is", null);
  const authUids = [...new Set((vinculos ?? []).map((v: any) => v.auth_uid).filter(Boolean))];
  if (authUids.length !== 1) return null;
  const { data: conta } = await admin.auth.admin.getUserById(authUids[0]);
  const email = String(conta?.user?.email ?? "").trim().toLowerCase();
  return email || null;
}
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const { cpf, senha, acao } = await req.json().catch(() => ({}));
  const digits = String(cpf ?? "").replace(/\D/g, "");
  if (digits.length !== 11 || (acao !== "verificar" && !senha))
    return json({ erro: "credenciais inválidas" }, 401);
  const url = Deno.env.get("SUPABASE_URL")!;
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  if (acao === "verificar") {
    const { data: rows } = await admin.from("users").select("id,email").eq("cpf", digits).limit(2);
    if (!rows || rows.length !== 1)
      return json({ erro: "cpf_nao_encontrado" }, 404);
    const email = await emailDaContaVinculada(admin, rows[0].id) || rows[0].email;
    if (!email)
      return json({ erro: "cpf_nao_encontrado" }, 404);
    return json({ ok: true });
  }
  const hashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(digits));
  const cpfHash = [...new Uint8Array(hashBuf)].map(b => b.toString(16).padStart(2, "0")).join("");
  const { data: tentativa } = await admin.from("tentativas_login")
    .select("bloqueado_ate").eq("cpf_hash", cpfHash).maybeSingle();
  if (tentativa?.bloqueado_ate && new Date(tentativa.bloqueado_ate).getTime() > Date.now()) {
    const restante = Math.max(1, Math.ceil((new Date(tentativa.bloqueado_ate).getTime() - Date.now()) / 1000));
    return json({ erro: "bloqueado", retry_after_seconds: restante }, 429);
  }
  const falhar = async () => {
    const { data } = await admin.rpc("registrar_falha_login", { p_cpf_hash: cpfHash });
    const row = Array.isArray(data) ? data[0] : data;
    if (row?.bloqueado_ate && new Date(row.bloqueado_ate).getTime() > Date.now()) {
      const restante = Math.max(1, Math.ceil((new Date(row.bloqueado_ate).getTime() - Date.now()) / 1000));
      return json({ erro: "bloqueado", retry_after_seconds: restante }, 429);
    }
    return json({ erro: "credenciais inválidas" }, 401);
  };
  const sucesso = async (email: string) => {
    await admin.from("tentativas_login").delete().eq("cpf_hash", cpfHash);
    return json({ email });
  };
  const { data: rows } = await admin.from("users")
    .select("id,email").eq("cpf", digits).limit(2);
  if (!rows || rows.length !== 1)
    return falhar();
  const email = await emailDaContaVinculada(admin, rows[0].id) || rows[0].email;
  if (!email)
    return falhar();
  const anon = createClient(url, Deno.env.get("SUPABASE_ANON_KEY")!);
  const { error: authErr } = await anon.auth.signInWithPassword({ email, password: senha });
  if (!authErr) return sucesso(email);
  const { data: ok } = await admin.rpc("verificar_senha_legado",
    { p_usuario_id: rows[0].id, p_senha: senha });
  if (!ok) return falhar();
  return sucesso(email);
});
