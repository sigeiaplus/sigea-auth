// SIGEA-AUTH — Supabase Auth (substitui Firebase; interface preservada).
import { createClient } from "https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2.121.0/+esm";
const supabase = createClient(
  "https://biocjxggjjfeqmpuysik.supabase.co",
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImJpb2NqeGdnampmZXFtcHV5c2lrIiwicm9sZSI6ImFub24iLCJpYXQiOjE3NzQxODUwOTQsImV4cCI6MjA4OTc2MTA5NH0.3bL3dKqiWGoHROE6vSzf-7Orp0GLcLpn4mHtUSwC0dU",
  { auth: { persistSession: true, storage: window.localStorage, autoRefreshToken: true, detectSessionInUrl: false } }
);
const $ = id => document.getElementById(id);
const SESSAO_MAX_MS=24*60*60*1000,SESSAO_INICIO_KEY='sigeia_sessao_inicio',CPF_MASCARADO_KEY='sigeia_cpf_mascarado';
const mascararCPF=v=>{const d=String(v??'').replace(/\D/g,'');return d.length===11?`***.${d.slice(3,6)}.${d.slice(6,9)}-**`:'***.***.***-**';};
const salvarCpfMascarado=cpf=>{try{localStorage.setItem(CPF_MASCARADO_KEY,mascararCPF(cpf));}catch{}};
const marcarInicioSessao=()=>{try{localStorage.setItem(SESSAO_INICIO_KEY,String(Date.now()));}catch{}};
async function sessaoDentroDoPrazo(session){if(!session)return false;let inicio=0;try{inicio=Number(localStorage.getItem(SESSAO_INICIO_KEY)||0);}catch{}if(!inicio||Date.now()-inicio>=SESSAO_MAX_MS){try{localStorage.removeItem(SESSAO_INICIO_KEY);localStorage.removeItem(CPF_MASCARADO_KEY);}catch{}await supabase.auth.signOut({scope:'local'});return false;}return true;}

const cpfDigitos = v => v.replace(/\D/g,'');
const maskCPF=v=>{const d=cpfDigitos(v).slice(0,11);return d.replace(/(\d{3})(\d)/,'$1.$2').replace(/(\d{3})(\d)/,'$1.$2').replace(/(\d{3})(\d{1,2})$/,'$1-$2');};
$('login-identifier')?.addEventListener('input',e=>e.target.value=maskCPF(e.target.value));
const setLoading=v=>{const o=$('loading');if(o)o.hidden=!v;const s=document.querySelector('.btn-spinner');if(s)s.hidden=!v;};
function status(el,msg){ if(el){el.textContent=msg; el.hidden=!msg;} }


const SENT={'sirede':'SIREDE','sided':'SIDEGE','avaliacoes':'SIGEIA Avaliações','sialuno':'SIALUNO'};const sentSistema=SENT[new URLSearchParams(location.search).get('sent')]||null;
const LOGOS={'SIREDE':'./logo-sirede.svg?v=azul-verde-20261229','SIDEGE':'./logo-sidege.png?v=azul-verde-20261229','SIALUNO':'./logo-sialuno.png?v=azul-verde-20261229','SIGEIA Avaliações':'https://sigeiaplus.vercel.app/avaliacoes_logo.png?v=azul-verde-20261229'};
if(sentSistema){const b=$('sent-banner');if(b){b.textContent=`Você está acessando o ${sentSistema}`;b.hidden=false;}document.title=`Acessar o ${sentSistema}`;const img=$('brand-logo'),nome=$('brand-name'),titulo=$('auth-title');if(img&&LOGOS[sentSistema]){img.onerror=()=>{img.onerror=null;img.src='./logo.png?v=azul-verde-20261229';};img.src=LOGOS[sentSistema];img.alt=sentSistema;}if(nome)nome.textContent=sentSistema;if(titulo)titulo.textContent=`Entrar no ${sentSistema}`;}
let etapa=1;
function mostrarEtapa(n){etapa=n;const s1=$('login-step-1'),s2=$('login-step-2');if(s1)s1.hidden=n!==1;if(s2)s2.hidden=n!==2;$('step-dot-1')?.classList.toggle('active',n===1);$('step-dot-1')?.classList.toggle('done',n===2);$('step-dot-2')?.classList.toggle('active',n===2);const sub=$('auth-subtitle');if(sub)sub.textContent=n===1?'Informe seu CPF para continuar.':'Agora informe sua senha.';const alvo=n===1?$('login-identifier'):$('login-password');setTimeout(()=>alvo?.focus(),60);}
async function avancar(){const cpf=cpfDigitos($('login-identifier').value);const st=$('identifier-error');if(cpf.length!==11){status(st,'Informe um CPF válido.');$('login-identifier').setAttribute('aria-invalid','true');$('login-identifier').focus();return;}status(st,'');setLoading(true);const {error}=await supabase.functions.invoke('resolver-cpf',{body:{acao:'verificar',cpf}});setLoading(false);if(error){status(st,'CPF não encontrado. Confira o número ou procure a secretaria.');$('login-identifier').setAttribute('aria-invalid','true');$('login-identifier').focus();return;}$('login-identifier').removeAttribute('aria-invalid');const id=$('identity-cpf');if(id)id.textContent=mascararCPF(cpf);mostrarEtapa(2);}
$('next-button')?.addEventListener('click',avancar);
$('back-button')?.addEventListener('click',()=>{status($('form-status'),'');mostrarEtapa(1);});
$('login-identifier')?.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();avancar();}});

$('toggle-password')?.addEventListener('click',()=>{
  const p=$('login-password'),b=$('toggle-password');
  const mostrar=p.type==='password';
  p.type=mostrar?'text':'password';
  b.setAttribute('aria-pressed',String(mostrar));
  b.setAttribute('aria-label',mostrar?'Ocultar senha':'Mostrar senha');
  b.querySelector('.icon-eye')?.toggleAttribute('hidden',mostrar);
  b.querySelector('.icon-eye-off')?.toggleAttribute('hidden',!mostrar);
});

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
  marcarInicioSessao();salvarCpfMascarado(cpf);
  try{if(data?.user?.id)sessionStorage.removeItem('sigeia_troca_senha_adiada_'+data.user.id);}catch{}
  const {data:vinculos,error:errVinculos}=await supabase.functions.invoke('meus-vinculos');
  if(errVinculos){setLoading(false);status(st,'Não foi possível verificar seu acesso. Tente novamente.');return;}
  if(!vinculos?.perfis?.length){setLoading(false);status(st,'Conta sem vínculo ativo. Procure a secretaria para ativar seu acesso.');return;}
  location.href='./acesso.html'+location.search;
});

$('forgot-password-link')?.addEventListener('click',e=>{e.preventDefault();const cpf=cpfDigitos($('login-identifier').value);try{if(cpf.length===11)sessionStorage.setItem('sigeia_recuperacao_cpf',cpf);else sessionStorage.removeItem('sigeia_recuperacao_cpf');}catch{}location.href='./recuperacao.html';});
// Modal: Esc fecha, Tab fica preso dentro e o foco volta para quem abriu.
let focoAntesDoModal=null;
function fecharModalRecuperacao(){const m=$('forgot-modal');if(!m||m.hidden)return;m.hidden=true;if(focoAntesDoModal&&document.contains(focoAntesDoModal))focoAntesDoModal.focus();focoAntesDoModal=null;}
function vigiarModalRecuperacao(){const m=$('forgot-modal');if(!m)return;new MutationObserver(()=>{if(!m.hidden){if(!focoAntesDoModal)focoAntesDoModal=document.activeElement;const alvo=m.querySelector('button,a[href],input,[tabindex]');setTimeout(()=>alvo?.focus(),30);}}).observe(m,{attributes:true,attributeFilter:['hidden']});}
vigiarModalRecuperacao();
document.addEventListener('keydown',e=>{const m=$('forgot-modal');if(!m||m.hidden)return;
  if(e.key==='Escape'){e.preventDefault();fecharModalRecuperacao();return;}
  if(e.key!=='Tab')return;
  const focaveis=[...m.querySelectorAll('button:not([disabled]),a[href],input:not([disabled]),select,textarea,[tabindex]:not([tabindex="-1"])')].filter(el=>el.offsetParent!==null);
  if(!focaveis.length){e.preventDefault();return;}
  const primeiro=focaveis[0],ultimo=focaveis[focaveis.length-1];
  if(e.shiftKey&&document.activeElement===primeiro){e.preventDefault();ultimo.focus();}
  else if(!e.shiftKey&&document.activeElement===ultimo){e.preventDefault();primeiro.focus();}
  else if(!m.contains(document.activeElement)){e.preventDefault();primeiro.focus();}
});
$('forgot-close')?.addEventListener('click',fecharModalRecuperacao);
$('forgot-back-to-login')?.addEventListener('click',fecharModalRecuperacao);
(async()=>{const {data:{session}}=await supabase.auth.getSession();if(session&&await sessaoDentroDoPrazo(session))location.href='./acesso.html'+location.search;})();
export { supabase };
