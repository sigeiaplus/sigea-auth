// Edge Function: administração de perfil/perfil_usuario/usuários pelo
// painel do antigo SIPRO. As tabelas continuam fechadas (RLS sem policy);
// leitura e escrita acontecem só aqui, no servidor, após validar que quem
// pede é admin. Login do painel antigo é separado do SIGEIA-AUTH: o admin
// entra com login+senha do painel (conferidos aqui) e recebe um token
// assinado de curta duração. Também aceita sessão SIGEIA-AUTH de quem tem
// perfil admin. Senha de usuário nunca entra nem sai daqui.
import { createClient } from "jsr:@supabase/supabase-js@2";
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-admin-token",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) => Response.json(body, { status, headers: cors });
const PORTAIS = ["sirede", "sided", "sialuno", "avaliacoes"];
const b64url = (buf: ArrayBuffer | Uint8Array) =>
  btoa(String.fromCharCode(...new Uint8Array(buf as ArrayBuffer)))
    .replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const unb64url = (s: string) => {
  const b = atob(s.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
};
async function assinar(payload: Record<string, unknown>, segredo: string) {
  const corpo = b64url(new TextEncoder().encode(JSON.stringify(payload)));
  const chave = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(segredo), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", chave, new TextEncoder().encode(corpo));
  return `${corpo}.${b64url(sig)}`;
}
async function conferirToken(token: string, segredo: string) {
  const [corpo, sig] = token.split(".");
  if (!corpo || !sig) return null;
  const chave = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(segredo), { name: "HMAC", hash: "SHA-256" }, false, ["verify"],
  );
  const ok = await crypto.subtle.verify(
    "HMAC", chave, unb64url(sig), new TextEncoder().encode(corpo),
  ).catch(() => false);
  if (!ok) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(unb64url(corpo)));
    if (!payload.sub || !payload.exp || payload.exp < Date.now()) return null;
    return payload;
  } catch { return null; }
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const segredo = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
  const admin = createClient(Deno.env.get("SUPABASE_URL")!, segredo);
  const body = await req.json().catch(() => ({}));

  // Entrada do painel antigo (login separado): confere login+senha do admin
  // no servidor e devolve token assinado válido por 8 horas.
  if (body.acao === "entrar") {
    const login = String(body.login ?? "").trim();
    const senha = String(body.senha ?? "");
    if (!login || !senha) return json({ erro: "credenciais inválidas" }, 401);
    const { data: u } = await admin.from("users")
      .select("id,nome,login,role,ativo").eq("login", login).maybeSingle();
    if (!u || u.role !== "admin" || u.ativo === false)
      return json({ erro: "credenciais inválidas" }, 401);
    const { data: okHash } = await admin.rpc("verificar_senha_legado",
      { p_usuario_id: u.id, p_senha: senha });
    let ok = okHash === true;
    if (!ok) {
      const { data: linha } = await admin.from("users").select("senha").eq("id", u.id).maybeSingle();
      ok = !!linha?.senha && linha.senha === senha;
    }
    if (!ok) return json({ erro: "credenciais inválidas" }, 401);
    const exp = Date.now() + 8 * 60 * 60 * 1000;
    const token = await assinar({ sub: u.id, login: u.login, exp }, segredo);
    return json({ token, expira_em: new Date(exp).toISOString(),
      usuario: { id: u.id, nome: u.nome, login: u.login } });
  }

  // Quem pede precisa ser admin: token do painel antigo ou sessão
  // SIGEIA-AUTH com perfil admin ativo. Conferido a cada pedido.
  let adminId: string | null = null;
  let adminLogin = "admin";
  const tokenPainel = req.headers.get("x-admin-token") ?? "";
  if (tokenPainel) {
    const payload = await conferirToken(tokenPainel, segredo);
    if (payload) {
      const { data: u } = await admin.from("users")
        .select("id,login,role,ativo").eq("id", payload.sub).maybeSingle();
      if (u && u.role === "admin" && u.ativo !== false) {
        adminId = u.id; adminLogin = u.login;
      }
    }
  }
  if (!adminId) {
    const token = (req.headers.get("Authorization") ?? "").replace("Bearer ", "");
    if (token) {
      const { data: { user } } = await admin.auth.getUser(token).catch(() => ({ data: { user: null } }));
      if (user) {
        const { data: vinculos } = await admin.from("perfil_usuario")
          .select("user_id,perfil(nivel_acesso)").eq("auth_uid", user.id).eq("ativo", true);
        const ehAdmin = (vinculos ?? []).some((v: any) => v.perfil?.nivel_acesso === "admin");
        if (ehAdmin) { adminId = user.id; adminLogin = user.email ?? "admin-auth"; }
      }
    }
  }
  if (!adminId)
    return json({ erro: "sessão de administrador inválida. Saia e entre de novo no painel." }, 401);

  if (body.acao === "listar") {
    const [perfis, vinculos, usuarios, escolas] = await Promise.all([
      admin.from("perfil").select("id,nome,codigo,portal,nivel_acesso,descricao,ativo")
        .order("portal").order("nome"),
      admin.from("perfil_usuario")
        .select("id,user_id,perfil_id,escola_id,auth_uid,professor_id,aluno_id,ativo," +
          "perfil(nome,codigo,portal,nivel_acesso),escolas(nome)")
        .eq("ativo", true),
      admin.from("users").select("id,nome,login,cpf,email,role,escola_id,ativo").order("nome"),
      admin.from("escolas").select("id,nome").order("nome"),
    ]);
    const erro = perfis.error || vinculos.error || usuarios.error || escolas.error;
    if (erro) return json({ erro: "não foi possível ler perfis e usuários" }, 500);
    return json({ perfis: perfis.data ?? [], vinculos: vinculos.data ?? [],
      usuarios: usuarios.data ?? [], escolas: escolas.data ?? [] });
  }

  if (body.acao === "salvar_perfil") {
    const nome = String(body.nome ?? "").trim();
    const portal = String(body.portal ?? "").trim();
    const nivel = String(body.nivel_acesso ?? "").trim();
    let codigo = String(body.codigo ?? "").trim().toLowerCase().replace(/[^a-z0-9_]+/g, "_");
    if (!codigo) codigo = nivel.toLowerCase().replace(/[^a-z0-9_]+/g, "_");
    if (!nome || !nivel || !PORTAIS.includes(portal))
      return json({ erro: "Preencha nome do perfil, portal de acesso e nível de acesso." }, 400);
    const payload = { nome, portal, nivel_acesso: nivel, codigo,
      descricao: String(body.descricao ?? "").trim() || null,
      ativo: body.ativo !== false };
    const q = body.id
      ? admin.from("perfil").update(payload).eq("id", body.id)
      : admin.from("perfil").insert(payload);
    const { data, error } = await q.select("id,nome,codigo,portal,nivel_acesso,descricao,ativo").maybeSingle();
    if (error)
      return json({ erro: error.code === "23505"
        ? "Já existe um perfil com esse código." : "não foi possível salvar o perfil" }, 400);
    return json({ perfil: data });
  }

  if (body.acao === "salvar_usuario") {
    const nome = String(body.nome ?? "").trim();
    const cpf = String(body.cpf ?? "").replace(/\D/g, "");
    const email = String(body.email ?? "").trim() || null;
    const marcados: { perfil_id: string; escola_id: string | null }[] =
      Array.isArray(body.vinculos) ? body.vinculos : [];
    if (!nome) return json({ erro: "Preencha o nome da pessoa." }, 400);
    if (cpf && cpf.length !== 11) return json({ erro: "CPF precisa ter 11 dígitos." }, 400);
    if (!body.id && !cpf)
      return json({ erro: "Informe o CPF: ele é o login no SIGEIA-AUTH." }, 400);

    // Perfis marcados precisam existir; escola, quando informada, também.
    let perfisMarcados: any[] = [];
    if (marcados.length) {
      const { data, error } = await admin.from("perfil")
        .select("id,nivel_acesso,ativo").in("id", marcados.map((m) => m.perfil_id));
      if (error || !data || data.length !== new Set(marcados.map((m) => m.perfil_id)).size)
        return json({ erro: "Perfil marcado não encontrado. Recarregue a tela." }, 400);
      perfisMarcados = data;
      const escolaIds = [...new Set(marcados.map((m) => m.escola_id).filter(Boolean))];
      if (escolaIds.length) {
        const { data: esc } = await admin.from("escolas").select("id").in("id", escolaIds);
        if (!esc || esc.length !== escolaIds.length)
          return json({ erro: "Escola marcada não encontrada. Recarregue a tela." }, 400);
      }
    }
    const nivelDe = (perfilId: string) =>
      perfisMarcados.find((p) => p.id === perfilId)?.nivel_acesso ?? null;

    // Pessoa: nome, CPF (login no SIGEIA-AUTH) e e-mail. Sem senha aqui.
    // role/escola_id antigos ficam sincronizados com o primeiro perfil
    // durante a transição; aposentar é etapa separada.
    const payload: Record<string, unknown> = { nome, cpf: cpf || null, email };
    if (cpf) payload.login = cpf;
    if (marcados.length) {
      payload.role = nivelDe(marcados[0].perfil_id);
      payload.escola_id = marcados[0].escola_id || null;
    }
    let userId = body.id as string | undefined;
    if (userId) {
      const { error } = await admin.from("users").update(payload).eq("id", userId);
      if (error)
        return json({ erro: error.code === "23505"
          ? "Já existe uma pessoa com esse CPF." : "não foi possível salvar o usuário" }, 400);
    } else {
      const { data, error } = await admin.from("users").insert(payload).select("id").maybeSingle();
      if (error || !data)
        return json({ erro: error?.code === "23505"
          ? "Já existe uma pessoa com esse CPF." : "não foi possível criar o usuário" }, 400);
      userId = data.id;
    }

    // Vínculos: substitui os atuais preservando auth_uid/professor/aluno
    // dos que continuam iguais (mesmo perfil e mesma escola).
    const { data: anteriores } = await admin.from("perfil_usuario")
      .select("perfil_id,escola_id,auth_uid,professor_id,aluno_id").eq("user_id", userId);
    const { error: delErr } = await admin.from("perfil_usuario").delete().eq("user_id", userId);
    if (delErr) return json({ erro: "usuário salvo, mas os perfis não foram atualizados" }, 500);
    if (marcados.length) {
      const rows = marcados.map((m) => {
        const ant = (anteriores ?? []).find((v: any) =>
          v.perfil_id === m.perfil_id && (v.escola_id || null) === (m.escola_id || null));
        return { user_id: userId, perfil_id: m.perfil_id, escola_id: m.escola_id || null,
          ativo: true, auth_uid: ant?.auth_uid ?? null,
          professor_id: ant?.professor_id ?? null, aluno_id: ant?.aluno_id ?? null,
          criado_por: adminLogin };
      });
      const { error: insErr } = await admin.from("perfil_usuario").insert(rows);
      if (insErr) return json({ erro: "usuário salvo, mas os perfis não foram gravados" }, 500);
    }
    return json({ usuario_id: userId });
  }

  if (body.acao === "excluir_usuario") {
    if (!body.id) return json({ erro: "usuário não informado" }, 400);
    if (body.id === adminId) return json({ erro: "Você não pode excluir o próprio usuário." }, 400);
    const { error } = await admin.from("users").delete().eq("id", body.id);
    if (error)
      return json({ erro: "não foi possível excluir: a pessoa tem registros ligados a ela" }, 400);
    return json({ ok: true });
  }

  return json({ erro: "ação inválida" }, 400);
});
