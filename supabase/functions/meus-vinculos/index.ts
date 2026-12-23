// Edge Function: vínculos ativos do próprio usuário autenticado.
// Fonte: perfil_usuario + perfil (portal e nível vêm do perfil).
// perfil_usuario tem RLS sem policy para o cliente; a leitura é feita
// no servidor com service_role, restrita à conta da sessão.
// Reserva segura: se a conta ainda não tem vínculo novo, lê a antiga
// perfis_usuarios (que será aposentada em etapa separada). Nunca mistura
// as duas fontes para a mesma conta.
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

  const selectVinculos =
    "id,user_id,escola_id,professor_id,aluno_id,perfil(nome,codigo,portal,nivel_acesso,ativo)";
  let { data: vinculos, error } = await admin.from("perfil_usuario")
    .select(selectVinculos).eq("auth_uid", user.id).eq("ativo", true);
  if (error) return json({ erro: "não foi possível ler os vínculos" }, 500);
  vinculos = (vinculos ?? []).filter((v: any) => v.perfil?.ativo !== false);

  // Pessoa cadastrada no painel antes de ativar o login: o vínculo ainda
  // não tem auth_uid. Casa pelo e-mail único em users e completa o vínculo.
  if (!vinculos.length && user.email) {
    const { data: pessoas } = await admin.from("users")
      .select("id").ilike("email", user.email).limit(2);
    if (pessoas?.length === 1) {
      const { data: porPessoa } = await admin.from("perfil_usuario")
        .select(selectVinculos).eq("user_id", pessoas[0].id).eq("ativo", true)
        .is("auth_uid", null);
      const achados = (porPessoa ?? []).filter((v: any) => v.perfil?.ativo !== false);
      if (achados.length) {
        await admin.from("perfil_usuario").update({ auth_uid: user.id })
          .in("id", achados.map((v: any) => v.id));
        vinculos = achados;
      }
    }
  }

  let perfis: any[] = [];
  let nome: string | null = null;
  if (vinculos.length) {
    perfis = vinculos.map((v: any) => ({
      papel: v.perfil.nivel_acesso,
      portal: v.perfil.portal,
      perfil: v.perfil.nome,
      codigo: v.perfil.codigo,
      escola_id: v.escola_id,
    }));
    const userId = vinculos.find((v: any) => v.user_id)?.user_id;
    if (userId) {
      const { data } = await admin.from("users").select("nome").eq("id", userId).maybeSingle();
      nome = data?.nome ?? null;
    }
    if (!nome) {
      const profId = vinculos.find((v: any) => v.professor_id)?.professor_id;
      if (profId) {
        const { data } = await admin.from("professores").select("nome").eq("id", profId).maybeSingle();
        nome = data?.nome ?? null;
      }
    }
    if (!nome) {
      const alunoId = vinculos.find((v: any) => v.aluno_id)?.aluno_id;
      if (alunoId) {
        const { data } = await admin.from("alunos").select("nome_completo").eq("id", alunoId).maybeSingle();
        nome = data?.nome_completo ?? null;
      }
    }
  } else {
    // Reserva: fonte antiga, só enquanto a conta não tem vínculo novo.
    const { data: antigos, error: errAntigos } = await admin.from("perfis_usuarios")
      .select("papel,escola_id,usuario_legado_id,professor_id,aluno_id")
      .eq("auth_uid", user.id).eq("ativo", true);
    if (errAntigos) return json({ erro: "não foi possível ler os vínculos" }, 500);
    perfis = (antigos ?? []).map((p: any) => ({ papel: p.papel, escola_id: p.escola_id }));
    const legadoId = (antigos ?? []).find((p: any) => p.usuario_legado_id)?.usuario_legado_id;
    if (legadoId) {
      const { data } = await admin.from("users").select("nome").eq("id", legadoId).maybeSingle();
      nome = data?.nome ?? null;
    }
    if (!nome) {
      const { data } = await admin.from("users").select("nome").eq("id", user.id).maybeSingle();
      nome = data?.nome ?? null;
    }
  }

  const escolaIds = [...new Set(perfis.map((p) => p.escola_id).filter(Boolean))];
  let escolas: { id: string; nome: string }[] = [];
  if (escolaIds.length) {
    const { data } = await admin.from("escolas").select("id,nome").in("id", escolaIds);
    escolas = data ?? [];
  }
  return json({ nome, perfis, escolas });
});
