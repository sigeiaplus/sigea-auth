// Edge Function: secretaria/admin gera link de redefinicao para enviar
// ao usuario. Valida sessao e papel em perfis_usuarios no servidor;
// service_role so aqui. Nao expoe senha/hash.
import { createClient } from "jsr:@supabase/supabase-js@2";
Deno.serve(async (req) => {
  const admin = createClient(Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const token = (req.headers.get("Authorization") ?? "").replace("Bearer ", "");
  const { data: { user } } = await admin.auth.getUser(token);
  if (!user) return Response.json({ erro: "sessão inválida" }, { status: 401 });
  const { data: perfis } = await admin.from("perfis_usuarios")
    .select("papel").eq("auth_uid", user.id).eq("ativo", true);
  if (!perfis?.some(p => ["secretaria", "admin"].includes(p.papel)))
    return Response.json({ erro: "sem permissão" }, { status: 403 });
  const { cpf } = await req.json().catch(() => ({}));
  const digits = String(cpf ?? "").replace(/\D/g, "");
  if (digits.length !== 11)
    return Response.json({ erro: "CPF inválido" }, { status: 400 });
  const { data: rows } = await admin.from("users")
    .select("id,email").eq("cpf", digits).limit(2);
  if (!rows || rows.length !== 1 || !rows[0].email)
    return Response.json({ erro: "usuário sem e-mail cadastrado; secretaria deve preencher o e-mail" }, { status: 400 });
  const { data, error } = await admin.auth.admin.generateLink({
    type: "recovery", email: rows[0].email });
  if (error || !data?.properties?.action_link)
    return Response.json({ erro: "não foi possível gerar o link" }, { status: 400 });
  return Response.json({ link: data.properties.action_link });
});
