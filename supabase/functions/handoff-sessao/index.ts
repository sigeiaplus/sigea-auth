// Handoff seguro entre domínios: código aleatório de uso único, 2 min,
// só o hash fica guardado. Quem pode entrar em cada sistema vem de
// perfil_usuario + perfil: o portal do perfil diz o sistema e o nível
// de acesso vira o papel na sessão. Sem lista fixa de papéis no código.
// Reserva segura: conta sem vínculo novo ainda lê perfis_usuarios.
// Compatibilidades: Avaliações é portal do professor do SIDEGE; admin
// geral (sem escola) entra em qualquer portal.
import { createClient } from "jsr:@supabase/supabase-js@2";
const cors = {"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS"};
const json = (b: unknown, s = 200) => Response.json(b, { status: s, headers: cors });
async function hash(v: string) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v));
  return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
const PORTAL_DO_SISTEMA: Record<string, string> = {
  "SIDED": "sided", "SIREDE+": "sirede", "SIGEIA Avaliações": "avaliacoes", "SIALUNO": "sialuno",
};
// Reserva antiga, só para conta que ainda não tem vínculo em perfil_usuario.
const PAPEIS_ANTIGOS: Record<string, string[]> = {
  "SIDED": ["professor", "professor_individual", "admin"],
  "SIREDE+": ["admin", "secretaria", "diretor"],
  "SIGEIA Avaliações": ["professor", "professor_individual", "admin"],
};

async function vinculosDaConta(admin: any, authUid: string) {
  const sel = "id,user_id,escola_id,professor_id,aluno_id,perfil(nome,codigo,portal,nivel_acesso,ativo)";
  let { data } = await admin.from("perfil_usuario").select(sel)
    .eq("auth_uid", authUid).eq("ativo", true);
  let vinculos = (data ?? []).filter((v: any) => v.perfil?.ativo !== false);
  if (!vinculos.length) {
    // Vínculo cadastrado antes da ativação: casa pelo e-mail único e completa.
    const email = (await admin.auth.admin.getUserById(authUid)).data.user?.email;
    if (email) {
      const { data: pessoas } = await admin.from("users")
        .select("id").ilike("email", email).limit(2);
      if (pessoas?.length === 1) {
        const { data: porPessoa } = await admin.from("perfil_usuario").select(sel)
          .eq("user_id", pessoas[0].id).eq("ativo", true).is("auth_uid", null);
        const achados = (porPessoa ?? []).filter((v: any) => v.perfil?.ativo !== false);
        if (achados.length) {
          await admin.from("perfil_usuario").update({ auth_uid: authUid })
            .in("id", achados.map((v: any) => v.id));
          vinculos = achados;
        }
      }
    }
  }
  return vinculos;
}

function serveParaSistema(v: any, sistema: string) {
  const portal = PORTAL_DO_SISTEMA[sistema];
  if (!portal) return false;
  if (v.perfil.portal === portal) return true;
  if (v.perfil.nivel_acesso === "admin" && !v.escola_id) return true;
  if (sistema === "SIGEIA Avaliações" && v.perfil.portal === "sided" &&
      ["professor", "professor_individual"].includes(v.perfil.nivel_acesso)) return true;
  return false;
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const admin = createClient(Deno.env.get("SUPABASE_URL")!,
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const body = await req.json().catch(() => ({}));

  if (body.acao === "criar") {
    const token = (req.headers.get("Authorization") ?? "").replace("Bearer ", "");
    const { data: { user }, error } = await admin.auth.getUser(token);
    if (error || !user) return json({ erro: "sessão inválida" }, 401);
    const sistema = String(body.sistema);
    if (!PORTAL_DO_SISTEMA[sistema]) return json({ erro: "sistema inválido" }, 400);
    const vinculos = await vinculosDaConta(admin, user.id);
    let escolaId = body.escola_id || null;
    if (vinculos.length) {
      const servem = vinculos.filter((v: any) => serveParaSistema(v, sistema));
      const escolhido = servem.find((v: any) => !escolaId || !v.escola_id || v.escola_id === escolaId);
      if (!escolhido) return json({ erro: "vínculo não encontrado" }, 403);
      escolaId = escolaId || escolhido.escola_id;
    } else {
      let q = admin.from("perfis_usuarios").select("papel,escola_id")
        .eq("auth_uid", user.id).eq("ativo", true).in("papel", PAPEIS_ANTIGOS[sistema] ?? []);
      if (escolaId) q = q.eq("escola_id", escolaId);
      const { data: perfis, error: pErr } = await q;
      if (pErr || !perfis?.length) return json({ erro: "vínculo não encontrado" }, 403);
      escolaId = escolaId || perfis[0].escola_id;
    }
    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const codigo = btoa(String.fromCharCode(...bytes))
      .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
    const { error: iErr } = await admin.from("handoffs_sessao").insert({
      codigo_hash: await hash(codigo), auth_uid: user.id, escola_id: escolaId,
      sistema, expira_em: new Date(Date.now() + 120000).toISOString(),
    });
    if (iErr) return json({ erro: "não foi possível criar acesso" }, 500);
    return json({ codigo });
  }

  if (body.acao === "trocar" && body.codigo) {
    const agora = new Date().toISOString();
    const { data: h, error } = await admin.from("handoffs_sessao")
      .update({ usado_em: agora }).eq("codigo_hash", await hash(String(body.codigo)))
      .is("usado_em", null).gt("expira_em", agora).select("*").maybeSingle();
    if (error || !h) return json({ erro: "acesso expirado ou já utilizado" }, 401);

    let usuario: any = null;
    let papel: string | null = null;
    const vinculos = await vinculosDaConta(admin, h.auth_uid);
    if (vinculos.length) {
      const escolhido = vinculos.find((v: any) =>
        serveParaSistema(v, h.sistema) && (!v.escola_id || v.escola_id === h.escola_id));
      if (!escolhido) return json({ erro: "vínculo não encontrado" }, 403);
      papel = escolhido.perfil.nivel_acesso;
      if (escolhido.user_id) {
        const { data } = await admin.from("users")
          .select("id,login,role,nome,email,escola_id").eq("id", escolhido.user_id).maybeSingle();
        usuario = data;
      }
      // SIDEGE procura o professor pelo id_login antigo (ex.: art01),
      // mas o login novo em users é o CPF. Sem ligar os dois, a sessão
      // nasce e o SIDEGE não encontra o professor e volta pra landing.
      if (h.sistema === "SIDED" || h.sistema === "SIGEIA Avaliações") {
        let professorId = escolhido.professor_id || null;
        if (!professorId && escolhido.user_id) {
          const { data: acesso } = await admin.from("usuarios_acesso")
            .select("servidor_id").eq("user_id", escolhido.user_id)
            .eq("escola_id", h.escola_id).maybeSingle();
          if (acesso?.servidor_id) {
            const { data: servidor } = await admin.from("servidores")
              .select("professor_legado_id").eq("id", acesso.servidor_id).maybeSingle();
            professorId = servidor?.professor_legado_id || null;
          }
          if (professorId) {
            await admin.from("perfil_usuario").update({ professor_id: professorId })
              .eq("id", escolhido.id);
          }
        }
        if (!professorId) return json({
          erro: "Seu acesso de professor ainda não está ligado ao cadastro de professor da escola. Procure a secretaria para vincular em Servidores/Usuários.",
        }, 403);
        const { data: prof } = await admin.from("professores")
          .select("id,id_login,nome,escola_id").eq("id", professorId).maybeSingle();
        if (!prof?.id_login) return json({
          erro: "Cadastro de professor não encontrado para este acesso. Procure a secretaria.",
        }, 403);
        usuario = { ...(usuario ?? {}), id: usuario?.id ?? prof.id,
          professor_id: prof.id, login: prof.id_login, role: papel,
          nome: usuario?.nome ?? prof.nome, email: usuario?.email ?? null,
          escola_id: h.escola_id || prof.escola_id };
      } else if (!usuario && escolhido.professor_id) {
        const { data: p } = await admin.from("professores")
          .select("id,id_login,nome,escola_id").eq("id", escolhido.professor_id).maybeSingle();
        if (p) usuario = { id: p.id, login: p.id_login, role: papel, nome: p.nome,
          email: null, escola_id: p.escola_id };
      }
    } else {
      const { data: perfil } = await admin.from("perfis_usuarios").select("*")
        .eq("auth_uid", h.auth_uid).eq("ativo", true)
        .in("papel", PAPEIS_ANTIGOS[h.sistema] ?? []).eq("escola_id", h.escola_id).maybeSingle();
      if (!perfil) return json({ erro: "vínculo não encontrado" }, 403);
      papel = perfil.papel;
      if (perfil.usuario_legado_id) {
        const { data } = await admin.from("users")
          .select("id,login,role,nome,email,escola_id").eq("id", perfil.usuario_legado_id).maybeSingle();
        usuario = data;
      }
      if (!usuario && perfil.professor_id) {
        const { data: p } = await admin.from("professores")
          .select("id,id_login,nome,escola_id").eq("id", perfil.professor_id).maybeSingle();
        if (p) usuario = { id: p.id, login: p.id_login, role: "professor", nome: p.nome,
          email: null, escola_id: p.escola_id };
      }
    }
    if (!usuario) {
      const { data } = await admin.from("users")
        .select("id,login,role,nome,email,escola_id").eq("id", h.auth_uid).maybeSingle();
      usuario = data;
    }
    if (!usuario?.login) return json({ erro: "usuário legado não encontrado" }, 403);
    usuario.escola_id = h.escola_id || usuario.escola_id;
    usuario.role = papel;
    usuario.escolaId = usuario.escola_id;
    usuario.sistema = h.sistema;
    // Sessão só nasce do e-mail da conta Auth. O e-mail do cadastro antigo
    // (users/professores) pode ser outro e o link falhava em silêncio,
    // deixando a tela "logada" sem sessão para salvar.
    const email = (await admin.auth.admin.getUserById(h.auth_uid)).data.user?.email;
    if (!email) return json({ erro: "conta sem e-mail de acesso. Procure a secretaria." }, 403);
    const { data: link, error: linkErr } =
      await admin.auth.admin.generateLink({ type: "magiclink", email });
    const tokenHash = link?.properties?.hashed_token || null;
    if (linkErr || !tokenHash)
      return json({ erro: "não foi possível estabelecer a sessão. Entre de novo pelo SIGEIA-AUTH." }, 500);
    return json({ usuario, escola_id: h.escola_id, token_hash: tokenHash });
  }
  return json({ erro: "ação inválida" }, 400);
});
