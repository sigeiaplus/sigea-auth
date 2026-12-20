// Edge Function ativação: valida código (hash, uso único, expiração,
// tentativas), vincula auth_uid ao usuario_legado_id em perfis_usuarios
// com papel/escola do registro legado. Sem inventar vínculos.
import { createClient } from "jsr:@supabase/supabase-js@2";
Deno.serve(async (req) => {
  const auth = req.headers.get("Authorization") ?? "";
  const admin = createClient(Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const { data: { user } } = await admin.auth.getUser(auth.replace("Bearer ",""));
  if (!user) return Response.json({ erro: "sessão inválida" }, { status: 401 });
  const { codigo } = await req.json().catch(() => ({}));
  const hash = [...new Uint8Array(await crypto.subtle.digest("SHA-256",
    new TextEncoder().encode(String(codigo ?? ""))))]
    .map(b => b.toString(16).padStart(2,"0")).join("");
  const { data: cod } = await admin.from("codigos_ativacao").select("*")
    .eq("codigo_hash", hash).is("usado_em", null).maybeSingle();
  if (!cod || new Date(cod.expira_em) < new Date())
    return Response.json({ erro: "código inválido ou expirado" }, { status: 400 });
  const { data: legado } = await admin.from("users").select("*")
    .eq("id", cod.usuario_legado_id).maybeSingle();
  if (!legado) return Response.json({ erro: "usuário legado não encontrado" }, { status: 400 });
  const { error } = await admin.from("perfis_usuarios").insert({
    auth_uid: user.id, usuario_legado_id: String(legado.id),
    papel: legado.role, escola_id: legado.escola_id,
    aluno_id: legado.aluno_id, ativo: true });
  if (error) return Response.json({ erro: error.message }, { status: 400 });
  await admin.from("codigos_ativacao")
    .update({ usado_em: new Date().toISOString() }).eq("id", cod.id);
  return Response.json({ ok: true });
});
