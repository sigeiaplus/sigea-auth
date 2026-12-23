import { createClient } from "jsr:@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS"};
const json=(b:unknown,s=200)=>Response.json(b,{status:s,headers:cors});
async function hash(v:string){const d=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(v));return [...new Uint8Array(d)].map(x=>x.toString(16).padStart(2,"0")).join("");}
Deno.serve(async(req)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 const admin=createClient(Deno.env.get("SUPABASE_URL")!,Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
 const body=await req.json().catch(()=>({}));
 if(body.acao==="criar"){
  const token=(req.headers.get("Authorization")??"").replace("Bearer ","");
  const {data:{user},error}=await admin.auth.getUser(token);
  if(error||!user)return json({erro:"sessão inválida"},401);
  const PAPEIS:Record<string,string[]>={"SIDED":["professor","professor_individual","admin"],"SIREDE+":["admin","secretaria","diretor"],"SIGEIA Avaliações":["professor","professor_individual","admin"]};
  const papeis=PAPEIS[String(body.sistema)];
  if(!papeis)return json({erro:"sistema inválido"},400);
  let q=admin.from("perfis_usuarios").select("papel,escola_id").eq("auth_uid",user.id).eq("ativo",true).in("papel",papeis);
  if(body.escola_id)q=q.eq("escola_id",body.escola_id);
  const {data:perfis,error:pErr}=await q;
  if(pErr||!perfis?.length)return json({erro:"vínculo não encontrado"},403);
  const bytes=crypto.getRandomValues(new Uint8Array(32));
  const codigo=btoa(String.fromCharCode(...bytes)).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
  const {error:iErr}=await admin.from("handoffs_sessao").insert({codigo_hash:await hash(codigo),auth_uid:user.id,escola_id:body.escola_id||perfis[0].escola_id,sistema:String(body.sistema),expira_em:new Date(Date.now()+120000).toISOString()});
  if(iErr)return json({erro:"não foi possível criar acesso"},500);
  return json({codigo});
 }
 if(body.acao==="trocar"&&body.codigo){
  const agora=new Date().toISOString();
  const {data:h,error}=await admin.from("handoffs_sessao").update({usado_em:agora}).eq("codigo_hash",await hash(String(body.codigo))).is("usado_em",null).gt("expira_em",agora).select("*").maybeSingle();
  if(error||!h)return json({erro:"acesso expirado ou já utilizado"},401);
  const {data:perfil}=await admin.from("perfis_usuarios").select("*").eq("auth_uid",h.auth_uid).eq("ativo",true).in("papel",({"SIDED":["professor","professor_individual","admin"],"SIREDE+":["admin","secretaria","diretor"],"SIGEIA Avaliações":["professor","professor_individual","admin"]} as Record<string,string[]>)[h.sistema]||[]).eq("escola_id",h.escola_id).maybeSingle();
  if(!perfil)return json({erro:"vínculo não encontrado"},403);
  let usuario=null;
  if(perfil.usuario_legado_id){
   const {data}=await admin.from("users").select("id,login,role,nome,email,escola_id").eq("id",perfil.usuario_legado_id).maybeSingle();usuario=data;
  }
  if(!usuario&&perfil.professor_id){
   const {data:p}=await admin.from("professores").select("id,id_login,nome,escola_id").eq("id",perfil.professor_id).maybeSingle();
   if(p)usuario={id:p.id,login:p.id_login,role:"professor",nome:p.nome,email:null,escola_id:p.escola_id};
  }
  if(!usuario){
   const {data}=await admin.from("users").select("id,login,role,nome,email,escola_id").eq("id",h.auth_uid).maybeSingle();usuario=data;
  }
  if(!usuario?.login)return json({erro:"usuário legado não encontrado"},403);
  usuario.escola_id=h.escola_id||usuario.escola_id;
  usuario.role=perfil.papel;usuario.escolaId=usuario.escola_id;usuario.sistema=h.sistema;
  // Sessão só nasce do e-mail da conta Auth. O e-mail do cadastro antigo
  // (users/professores) pode ser outro e o link falhava em silêncio,
  // deixando a tela "logada" sem sessão para salvar.
  const email=(await admin.auth.admin.getUserById(h.auth_uid)).data.user?.email;
  if(!email)return json({erro:"conta sem e-mail de acesso. Procure a secretaria."},403);
  const {data:link,error:linkErr}=await admin.auth.admin.generateLink({type:"magiclink",email});
  const tokenHash=link?.properties?.hashed_token||null;
  if(linkErr||!tokenHash)return json({erro:"não foi possível estabelecer a sessão. Entre de novo pelo SIGEIA-AUTH."},500);
  return json({usuario,escola_id:h.escola_id,token_hash:tokenHash});
 }
 return json({erro:"ação inválida"},400);
});
