// Edge Function: recuperação de senha por questionário de escrita.
// Pedido de Henrique em 2026-12-27.
//
// Primeiro acesso: a pessoa logada configura o endereço onde mora
// em campos (logradouro, número, bairro, cidade e UF) e escolhe a
// própria pergunta de recuperação, com resposta. Só hashes com salt
// ficam no banco
// (recuperacao_senha_questionario, tabela fechada).
//
// Esqueci minha senha: CPF + nome completo + nascimento conferem no
// cadastro; depois o mini questionário, só campos de escrita, sem
// opções, com a ordem embaralhada a cada erro. Correto libera criar
// nova senha. Errar 2 vezes bloqueia o login por 30 minutos na mesma
// trava do resolver-cpf (tentativas_login). O link da secretaria
// continua valendo e destrava ao redefinir.
//
// Publicar com verify_jwt DESLIGADO: status/configurar exigem a sessão
// no cabeçalho e são conferidos aqui; iniciar/confirmar/definir são
// públicos com limite de tentativas e tokens de uso único.
import { createClient } from "jsr:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...cors },
  });

const BLOQUEIO_MINUTOS = 30;
const MAX_TENTATIVAS = 2;
const texto = (v: unknown) => String(v ?? "").trim();
const digitos = (v: unknown) => texto(v).replace(/\D/g, "");
// Comparação tolerante a acento, caixa, pontuação e espaços repetidos:
// a pessoa escreve a resposta, não escolhe opção.
const normalizar = (v: unknown) =>
  texto(v).normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .toLocaleUpperCase("pt-BR").replace(/[^A-Z0-9]+/g, " ")
    .replace(/\s+/g, " ").trim();

async function sha256Hex(valor: string) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(valor));
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function aleatorioHex(bytes = 16) {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}
function tokenAleatorio() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const embaralhar = <T,>(lista: T[]) => {
  const a = [...lista];
  for (let i = a.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
};
const ORDEM_BASE = ["endereco", "resposta"];
function faltasSenha(senha: string) {
  const faltas: string[] = [];
  if (senha.length < 8) faltas.push("pelo menos 8 caracteres");
  if (!/[A-Z]/.test(senha)) faltas.push("uma letra maiúscula");
  if (!/[a-z]/.test(senha)) faltas.push("uma letra minúscula");
  if (!/\d/.test(senha)) faltas.push("um número");
  if (!/[#\-@!&*]/.test(senha)) faltas.push("um símbolo (# - @ ! & *)");
  return faltas;
}
const ERRO_GENERICO = "Não foi possível confirmar. Confira os dados e tente novamente.";
const ERRO_SECRETARIA =
  "A recuperação por questionário ainda não está configurada para esta conta. " +
  "Procure a secretaria da escola para gerar um link de redefinição de senha.";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return json({ ok: true });
  if (req.method !== "POST") return json({ erro: "Método não permitido." }, 405);
  const url = Deno.env.get("SUPABASE_URL")!;
  const admin = createClient(url, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const body = await req.json().catch(() => ({}));
  const acao = texto(body.acao);

  // ---- ações de quem já está logado (primeiro acesso) ----
  if (acao === "status" || acao === "configurar") {
    const authHeader = req.headers.get("Authorization") ?? "";
    const token = authHeader.replace(/^Bearer\s+/i, "");
    if (!token) return json({ erro: "Sessão não encontrada. Entre novamente." }, 401);
    const { data: conta, error: erroConta } = await admin.auth.getUser(token);
    if (erroConta || !conta?.user) return json({ erro: "Sessão inválida. Entre novamente." }, 401);
    const authUid = conta.user.id;
    const { data: vinculos } = await admin.from("perfil_usuario")
      .select("user_id").eq("auth_uid", authUid).eq("ativo", true);
    const userIds = [...new Set((vinculos ?? []).map((v: any) => v.user_id).filter(Boolean))];
    let pessoa: any = null;
    if (userIds.length) {
      const { data } = await admin.from("users").select("id,nome,cpf").in("id", userIds);
      pessoa = (data ?? []).find((u: any) => digitos(u.cpf).length === 11) ?? null;
    }
    if (!pessoa) {
      return json({
        erro: "Não foi possível ligar sua conta ao cadastro com CPF. Procure a secretaria.",
      }, 400);
    }
    const { data: existente } = await admin.from("recuperacao_senha_questionario")
      .select("user_id,logradouro_hash,numero_hash,bairro_hash,cidade_hash,uf_hash")
      .eq("user_id", pessoa.id).maybeSingle();
    const jaConfigurado = !!existente?.logradouro_hash && !!existente?.numero_hash &&
      !!existente?.bairro_hash && !!existente?.cidade_hash && !!existente?.uf_hash;
    if (acao === "status") return json({ configurado: jaConfigurado });
    // Só no primeiro acesso: quem já configurou não reconfigura aqui.
    if (jaConfigurado) return json({ ok: true, configurado: true });
    const endereco = body.endereco && typeof body.endereco === "object" ? body.endereco : {};
    const logradouro = normalizar(endereco.logradouro);
    const numero = normalizar(endereco.numero);
    const bairro = normalizar(endereco.bairro);
    const cidade = normalizar(endereco.cidade);
    const uf = normalizar(endereco.uf);
    const pergunta = texto(body.pergunta).replace(/\s+/g, " ");
    const resposta = normalizar(body.resposta);
    if (logradouro.length < 3) return json({ erro: "Escreva o logradouro onde você mora." }, 400);
    if (!numero) return json({ erro: "Escreva o número do endereço onde você mora." }, 400);
    if (bairro.length < 2) return json({ erro: "Escreva o bairro onde você mora." }, 400);
    if (cidade.length < 2) return json({ erro: "Escreva a cidade onde você mora." }, 400);
    if (!/^[A-Z]{2}$/.test(uf)) return json({ erro: "Escreva a UF onde você mora, com 2 letras." }, 400);
    if (pergunta.length < 8 || pergunta.length > 160) return json({ erro: "Escreva uma pergunta curta de recuperação." }, 400);
    if (resposta.length < 2) return json({ erro: "Escreva a resposta da sua pergunta." }, 400);
    const salt = aleatorioHex(16);
    const registro = {
      user_id: pessoa.id,
      auth_uid: authUid,
      cpf_hash: await sha256Hex(digitos(pessoa.cpf)),
      pergunta,
      salt,
      endereco_hash: null,
      conjuge_hash: null,
      logradouro_hash: await sha256Hex(`${salt}:logradouro:${logradouro}`),
      numero_hash: await sha256Hex(`${salt}:numero:${numero}`),
      bairro_hash: await sha256Hex(`${salt}:bairro:${bairro}`),
      cidade_hash: await sha256Hex(`${salt}:cidade:${cidade}`),
      uf_hash: await sha256Hex(`${salt}:uf:${uf}`),
      resposta_hash: await sha256Hex(`${salt}:${resposta}`),
      tentativas: 0,
      bloqueado_ate: null,
      desafio_hash: null,
      desafio_expira_em: null,
      verificacao_hash: null,
      verificacao_expira_em: null,
      atualizado_em: new Date().toISOString(),
    };
    const { error } = await admin.from("recuperacao_senha_questionario")
      .upsert(registro, { onConflict: "user_id" });
    if (error) return json({ erro: "Não foi possível salvar agora. Tente novamente." }, 500);
    return json({ ok: true, configurado: true });
  }

  // ---- esqueci minha senha (público, com trava) ----
  const cpf = digitos(body.cpf);
  if (cpf.length !== 11) return json({ erro: "Informe um CPF válido." }, 400);
  const cpfHash = await sha256Hex(cpf);
  const { data: questionario } = await admin.from("recuperacao_senha_questionario")
    .select("*").eq("cpf_hash", cpfHash).maybeSingle();
  const { data: travaLogin } = await admin.from("tentativas_login")
    .select("bloqueado_ate").eq("cpf_hash", cpfHash).maybeSingle();
  const bloqueadoAte = [questionario?.bloqueado_ate, travaLogin?.bloqueado_ate]
    .filter(Boolean).map((d: string) => new Date(d).getTime())
    .filter((t: number) => t > Date.now()).sort((a: number, b: number) => b - a)[0];
  if (bloqueadoAte) {
    return json({
      erro: `Login bloqueado por tentativas de recuperação. Aguarde ${Math.ceil((bloqueadoAte - Date.now()) / 60000)} minuto(s) ou procure a secretaria.`,
      bloqueado: true,
      retry_after_seconds: Math.max(1, Math.ceil((bloqueadoAte - Date.now()) / 1000)),
    }, 429);
  }
  const registrarErro = async () => {
    if (!questionario) return json({ erro: ERRO_GENERICO, ordem: embaralhar(ORDEM_BASE) }, 400);
    const tentativas = (questionario.tentativas ?? 0) + 1;
    if (tentativas >= MAX_TENTATIVAS) {
      const ate = new Date(Date.now() + BLOQUEIO_MINUTOS * 60 * 1000).toISOString();
      await admin.from("recuperacao_senha_questionario")
        .update({ tentativas: 0, bloqueado_ate: ate, desafio_hash: null, desafio_expira_em: null })
        .eq("user_id", questionario.user_id);
      await admin.from("tentativas_login").upsert(
        { cpf_hash: cpfHash, falhas: 3, bloqueado_ate: ate, atualizado_em: new Date().toISOString() },
        { onConflict: "cpf_hash" },
      );
      return json({
        erro: `Dados não conferem. O login foi bloqueado por ${BLOQUEIO_MINUTOS} minutos. Procure a secretaria se precisar entrar antes.`,
        bloqueado: true,
        retry_after_seconds: BLOQUEIO_MINUTOS * 60,
        ordem: embaralhar(ORDEM_BASE),
      }, 429);
    }
    await admin.from("recuperacao_senha_questionario")
      .update({ tentativas }).eq("user_id", questionario.user_id);
    return json({
      erro: `${ERRO_GENERICO} Resta ${MAX_TENTATIVAS - tentativas} tentativa(s) antes do bloqueio do login.`,
      ordem: embaralhar(ORDEM_BASE),
    }, 400);
  };

  if (acao === "iniciar") {
    const nome = normalizar(body.nome);
    const nascimento = texto(body.dataNascimento);
    const { data: pessoas } = await admin.from("users").select("id,nome,cpf").eq("cpf", cpf).limit(2);
    const pessoa = pessoas?.length === 1 ? pessoas[0] : null;
    let nomeOk = !!pessoa && nome.length >= 5 && normalizar(pessoa.nome) === nome;
    let nascimentoOk = false;
    let cadastroIncompleto = false;
    if (pessoa) {
      const { data: acessos } = await admin.from("usuarios_acesso")
        .select("nome,data_nascimento,servidor_id,situacao").eq("user_id", pessoa.id);
      const servidorIds = (acessos ?? []).map((a: any) => a.servidor_id).filter(Boolean);
      let servidores: any[] = [];
      if (servidorIds.length) {
        const { data } = await admin.from("servidores")
          .select("nome,data_nascimento").in("id", servidorIds);
        servidores = data ?? [];
      }
      if (!servidores.length) {
        const { data } = await admin.from("servidores")
          .select("nome,data_nascimento").eq("documento", cpf);
        servidores = data ?? [];
      }
      const nomes = [pessoa.nome, ...(acessos ?? []).map((a: any) => a.nome), ...servidores.map((s) => s.nome)];
      nomeOk = nome.length >= 5 && nomes.some((n) => normalizar(n) === nome);
      const nascimentos = [...(acessos ?? []).map((a: any) => a.data_nascimento),
        ...servidores.map((s) => s.data_nascimento)].filter(Boolean).map(texto);
      nascimentoOk = !!nascimento && nascimentos.includes(nascimento);
      cadastroIncompleto = nomeOk && !nascimentos.length;
    }
    if (!pessoa || !nomeOk || !nascimentoOk) {
      if (cadastroIncompleto) return json({ erro: ERRO_SECRETARIA, nao_configurado: true }, 400);
      return registrarErro();
    }
    if (!questionario || questionario.user_id !== pessoa.id) {
      return json({ erro: ERRO_SECRETARIA, nao_configurado: true }, 400);
    }
    const desafio = tokenAleatorio();
    await admin.from("recuperacao_senha_questionario").update({
      desafio_hash: await sha256Hex(desafio),
      desafio_expira_em: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
      verificacao_hash: null,
      verificacao_expira_em: null,
    }).eq("user_id", pessoa.id);
    return json({ pergunta: questionario.pergunta, ordem: embaralhar(ORDEM_BASE), desafio });
  }

  if (acao === "confirmar") {
    const desafio = texto(body.desafio);
    if (!questionario || !desafio || questionario.desafio_hash !== await sha256Hex(desafio) ||
        !questionario.desafio_expira_em || new Date(questionario.desafio_expira_em).getTime() < Date.now()) {
      return json({ erro: "Esta tentativa expirou. Comece novamente.", ordem: embaralhar(ORDEM_BASE) }, 400);
    }
    const salt = questionario.salt;
    const endereco = body.endereco && typeof body.endereco === "object" ? body.endereco : {};
    const campoOk = async (campo: string, valor: unknown, hash: string | null) =>
      !!hash && await sha256Hex(`${salt}:${campo}:${normalizar(valor)}`) === hash;
    const ok =
      await campoOk("logradouro", endereco.logradouro, questionario.logradouro_hash) &&
      await campoOk("numero", endereco.numero, questionario.numero_hash) &&
      await campoOk("bairro", endereco.bairro, questionario.bairro_hash) &&
      await campoOk("cidade", endereco.cidade, questionario.cidade_hash) &&
      await campoOk("uf", endereco.uf, questionario.uf_hash) &&
      await sha256Hex(`${salt}:${normalizar(body.resposta)}`) === questionario.resposta_hash;
    if (!ok) return registrarErro();
    const verificacao = tokenAleatorio();
    await admin.from("recuperacao_senha_questionario").update({
      tentativas: 0,
      desafio_hash: null,
      desafio_expira_em: null,
      verificacao_hash: await sha256Hex(verificacao),
      verificacao_expira_em: new Date(Date.now() + 10 * 60 * 1000).toISOString(),
    }).eq("user_id", questionario.user_id);
    return json({ verificacao });
  }

  if (acao === "definir_senha") {
    const verificacao = texto(body.verificacao);
    const senha = String(body.senha ?? "");
    if (!questionario || !verificacao ||
        questionario.verificacao_hash !== await sha256Hex(verificacao) ||
        !questionario.verificacao_expira_em ||
        new Date(questionario.verificacao_expira_em).getTime() < Date.now()) {
      return json({ erro: "Esta liberação expirou. Comece novamente." }, 400);
    }
    const faltas = faltasSenha(senha);
    if (faltas.length) return json({ erro: `Falta na senha: ${faltas.join(", ")}.` }, 400);
    let authUid = questionario.auth_uid;
    if (!authUid) {
      const { data: vinculos } = await admin.from("perfil_usuario")
        .select("auth_uid").eq("user_id", questionario.user_id).eq("ativo", true);
      authUid = (vinculos ?? []).find((v: any) => v.auth_uid)?.auth_uid ?? null;
    }
    if (!authUid) return json({ erro: ERRO_SECRETARIA, nao_configurado: true }, 400);
    const { error } = await admin.auth.admin.updateUserById(authUid, { password: senha });
    if (error) {
      console.error("recuperacao definir_senha: updateUserById falhou",
        (error as any)?.code ?? "", texto((error as any)?.message));
      const msg = texto((error as any)?.message).toLowerCase();
      const especifico = /duplicate|users_email_partial_key|23505|already.*(regist|exist)/.test(msg)
        ? "O e-mail cadastrado já está em outra conta de acesso. A senha não foi alterada; procure a secretaria para conferir o cadastro."
        : /weak|password.*(short|length|character)/.test(msg)
        ? "A senha não atende às regras: pelo menos 8 caracteres, com letra maiúscula, minúscula, número e símbolo (# - @ ! & *)."
        : "Não foi possível criar a senha agora. Tente novamente; se continuar, procure a secretaria.";
      return json({ erro: especifico }, 400);
    }
    // Repara users.email para o e-mail real da conta vinculada
    // (pode ser o identificador interno invisível), para o login
    // por CPF resolver para esta conta.
    const { data: contaAtual } = await admin.auth.admin.getUserById(authUid);
    const emailConta = texto(contaAtual?.user?.email).toLowerCase();
    if (emailConta) {
      await admin.from("users").update({ email: emailConta })
        .eq("id", questionario.user_id).neq("email", emailConta);
    }
    await admin.from("recuperacao_senha_questionario").update({
      tentativas: 0, bloqueado_ate: null,
      verificacao_hash: null, verificacao_expira_em: null,
      atualizado_em: new Date().toISOString(),
    }).eq("user_id", questionario.user_id);
    await admin.from("tentativas_login").delete().eq("cpf_hash", cpfHash);
    return json({ ok: true });
  }

  return json({ erro: "Ação não reconhecida." }, 400);
});
