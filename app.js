// SIGEA-AUTH — Supabase Auth (substitui Firebase; interface preservada).
import { createClient } from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm";
const supabase = createClient(
  "https://biocjxggjjfeqmpuysik.supabase.co",
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImJpb2NqeGdnampmZXFtcHV5c2lrIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzQxODUwOTQsImV4cCI6MjA4OTc2MTA5NH0.3bL3dKqiWGoHROE6vSzf-7Orp0GLcLpn4mHtUSwC0dU"
);
const $ = id => document.getElementById(id);
const isEmail = v => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
function status(el,msg){ if(el){el.textContent=msg; el.hidden=!msg;} }

$('toggle-password')?.addEventListener('click',()=>{
  const p=$('login-password'); p.type=p.type==='password'?'text':'password';});

$('login-form')?.addEventListener('submit',async e=>{
  e.preventDefault();
  const id=$('login-identifier').value.trim(), pw=$('login-password').value;
  const st=$('form-status'), btn=$('submit-button');
  if(!isEmail(id)){status(st,'Informe seu e-mail. Login por CPF depende da ativação na secretaria.');return;}
  btn.disabled=true;
  const {data,error}=await supabase.auth.signInWithPassword({email:id,password:pw});
  btn.disabled=false;
  if(error){status(st,'E-mail ou senha incorretos.');return;}
  // Seleção de rede/sistema a partir dos vínculos reais.
  const {data:perfis}=await supabase.from('perfis_usuarios').select('*')
    .eq('auth_uid',data.user.id).eq('ativo',true);
  if(!perfis?.length){status(st,'Conta sem vínculo ativo. Procure a secretaria para ativar seu acesso.');return;}
  status(st,'Sessão iniciada. Selecione rede/sistema em acesso.html.');
  location.href='./acesso.html';
});

$('forgot-password-link')?.addEventListener('click',e=>{e.preventDefault();$('forgot-modal').hidden=false;});
$('forgot-close')?.addEventListener('click',()=>$('forgot-modal').hidden=true);
$('forgot-form')?.addEventListener('submit',async e=>{
  e.preventDefault();
  const id=$('forgot-identifier').value.trim(), st=$('forgot-status');
  if(!isEmail(id)){status(st,'Informe seu e-mail cadastrado.');return;}
  const {error}=await supabase.auth.resetPasswordForEmail(id);
  status(st,error?'Não foi possível enviar. Tente novamente.':'E-mail de recuperação enviado.');
});
supabase.auth.onAuthStateChange((_e,s)=>{ if(s) console.info('SIGEA-AUTH sessão ativa'); });
export { supabase };
