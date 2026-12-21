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


const SENT={'sirede':'SIREDE+','sided':'SIDED','avaliacoes':'SIGEIA Avaliações','sialuno':'SIALUNO'};const sentSistema=SENT[new URLSearchParams(location.search).get('sent')]||null;if(sentSistema){const b=$('sent-banner');if(b){b.textContent=`Você está acessando o ${sentSistema}`;b.hidden=false;}document.title=`SIGEIA — Acessar o ${sentSistema}`;}
let etapa=1;
function mostrarEtapa(n){etapa=n;const s1=$('login-step-1'),s2=$('login-step-2');if(s1)s1.hidden=n!==1;if(s2)s2.hidden=n!==2;$('step-dot-1')?.classList.toggle('active',n===1);$('step-dot-1')?.classList.toggle('done',n===2);$('step-dot-2')?.classList.toggle('active',n===2);const sub=$('auth-subtitle');if(sub)sub.textContent=n===1?'Informe seu CPF para continuar.':'Agora informe sua senha.';const alvo=n===1?$('login-identifier'):$('login-password');setTimeout(()=>alvo?.focus(),60);}
async function avancar(){const cpf=cpfDigitos($('login-identifier').value);const st=$('identifier-error');if(cpf.length!==11){status(st,'Informe um CPF válido.');$('login-identifier').setAttribute('aria-invalid','true');$('login-identifier').focus();return;}status(st,'');setLoading(true);const {error}=await supabase.functions.invoke('resolver-cpf',{body:{acao:'verificar',cpf}});setLoading(false);if(error){status(st,'CPF não encontrado. Confira o número ou procure a secretaria.');$('login-identifier').setAttribute('aria-invalid','true');$('login-identifier').focus();return;}$('login-identifier').removeAttribute('aria-invalid');const id=$('identity-cpf');if(id)id.textContent=maskCPF(cpf);mostrarEtapa(2);}
$('next-button')?.addEventListener('click',avancar);
$('back-button')?.addEventListener('click',()=>{status($('form-status'),'');mostrarEtapa(1);});
$('login-identifier')?.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();avancar();}});

$('toggle-password')?.addEventListener('click',()=>{
  const p=$('login-password'); p.type=p.type==='password'?'text':'password';});

$('login-form')?.addEventListener('submit',async e=>{
  e.preventDefault();
  if(etapa===1){avancar();return;}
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
  location.href='./acesso.html'+location.search;
});

$('forgot-password-link')?.addEventListener('click',e=>{e.preventDefault();$('forgot-modal').hidden=false;});
$('forgot-close')?.addEventListener('click',()=>$('forgot-modal').hidden=true);
$('forgot-back-to-login')?.addEventListener('click',()=>$('forgot-modal').hidden=true);
supabase.auth.onAuthStateChange((_e,s)=>{ if(s) console.info('SIGEA-AUTH sessão ativa'); });
export { supabase };
