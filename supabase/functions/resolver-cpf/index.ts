// Edge Function CPF -> e-mail (servidor; service_role só aqui).
// Recebe {cpf, senha}; localiza users.cpf, confere senha_hash bcrypt no
// banco via RPC verificar_senha_legado, e só então devolve o e-mail da
// própria conta para signInWithPassword. Nunca lista nem expõe terceiros.
import { createClient } from "jsr:@supabase/supabase-js@2";
Deno.serve(async (req) => {
  const { cpf, senha } = await req.json().catch(() => ({}));
  const digits = String(cpf ?? "").replace(/\D/g, "");
  if (digits.length !== 11 || !senha)
    return Response.json({ erro: "credenciais inválidas" }, { status: 401 });
  const admin = createClient(Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const { data: rows } = await admin.from("users")
    .select("id,email").eq("cpf", digits).limit(2);
  if (!rows || rows.length !== 1 || !rows[0].email)
    return Response.json({ erro: "credenciais inválidas" }, { status: 401 });
  const { data: ok } = await admin.rpc("verificar_senha_legado",
    { p_usuario_id: rows[0].id, p_senha: senha });
  if (!ok) return Response.json({ erro: "credenciais inválidas" }, { status: 401 });
  return Response.json({ email: rows[0].email });
});
