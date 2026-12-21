// SIGEA-AUTH — Supabase Auth (substitui Firebase; interface preservada).
import { createClient } from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2/+esm";
const supabase = createClient(
  "https://biocjxggjjfeqmpuysik.supabase.co",
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImJpb2NqeGdnampmZXFtcHV5c2lrIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzQxODUwOTQsImV4cCI6MjA4OTc2MTA5NH0.3bL3dKqiWGoHROE6vSzf-7Orp0GLcLpn4mHtUSwC0dU"
);
const $ = id => document.getElementById(id);
const cpfDigitos = v => v.replace(/\D/g,'');
const maskCPF=v=>{const d=cpfDigitos(v).slice(0,11);return d.replace(/(\d{3})(\d)/,'$1.$2').replace(/(\d{3})(\d)/,'$1.$2').replace(/(\d{3})(\d{1,2})$/,'$1-$2');};
$('login-identifier')?.addEventListener('input',e=>e.target.value=maskCPF(e.target.value));
const setLoading=v=>{const o=$('loading');if(o)o.hidden=!v;const s=document.querySelector('.btn-spinner');if(s)s.hidden=!v;};
function status(el,msg){ if(el){el.textContent=msg; el.hidden=!msg;} }

$('toggle-password')?.addEventListener('click',()=>{
  const p=$('login-password'); p.type=p.type==='password'?'text':'password';});

$('login-form')?.addEventListener('submit',async e=>{
  e.preventDefault();
  const cpf=cpfDigitos($('login-identifier').value), pw=$('login-password').value;
  const st=$('form-status'), btn=$('submit-button');
  if(cpf.length!==11){status(st,'Informe um CPF válido.');return;}
  btn.disabled=true; setLoading(true);
  const {data:res,error:errRes}=await supabase.functions.invoke('resolver-cpf',{body:{cpf,senha:pw}});
  if(errRes||!res?.email){btn.disabled=false;setLoading(false);let msg='CPF ou senha incorretos.';try{const b=await errRes?.context?.json();if(b?.retry_after_seconds)msg=`Muitas tentativas. Aguarde ${b.retry_after_seconds} segundos e tente novamente.`;}catch{}status(st,msg);return;}
  const {data,error}=await supabase.auth.signInWithPassword({email:res.email,password:pw});
  btn.disabled=false;
  if(error){setLoading(false);status(st,'CPF ou senha incorretos.');return;}
  const {data:vinculos,error:errVinculos}=await supabase.functions.invoke('meus-vinculos');
  if(errVinculos){setLoading(false);status(st,'Não foi possível verificar seu acesso. Tente novamente.');return;}
  if(!vinculos?.perfis?.length){setLoading(false);status(st,'Conta sem vínculo ativo. Procure a secretaria para ativar seu acesso.');return;}
  location.href='./acesso.html';
});

$('forgot-password-link')?.addEventListener('click',e=>{e.preventDefault();$('forgot-modal').hidden=false;});
$('forgot-close')?.addEventListener('click',()=>$('forgot-modal').hidden=true);
$('forgot-back-to-login')?.addEventListener('click',()=>$('forgot-modal').hidden=true);
supabase.auth.onAuthStateChange((_e,s)=>{ if(s) console.info('SIGEA-AUTH sessão ativa'); });
export { supabase };
