// Edge Function: valida codigo_hash (uso unico, expiracao, tentativas),
// vincula auth_uid ao usuario_legado_id em perfis_usuarios. service_role
// somente aqui no servidor, nunca no navegador.
Deno.serve(async()=>new Response(JSON.stringify({ok:false,erro:'implementar validacao'}),{status:501,headers:{'Content-Type':'application/json'}}));
