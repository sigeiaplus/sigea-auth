// SIGEIA+ - Rodape legal (Termos, Coleta de Dados e Cookies).
// Nesta tela de acesso nao ha medicao de visitas (sem Analytics): so sao
// guardados os dados necessarios para entrar, por isso nao ha banner de
// cookies para aceitar/recusar. A limpeza abaixo apaga a escolha antiga
// do banner e eventuais cookies de medicao gravados antes desta mudanca.
(function () {
  'use strict';
  try { localStorage.removeItem('sigeia_cookies_escolha'); } catch (e) {}
  document.cookie.split(';').forEach(function (parte) {
    var nome = parte.split('=')[0].trim();
    if (nome.indexOf('_ga') === 0 || nome === '_gid') {
      var host = location.hostname;
      [host, '.' + host].forEach(function (dominio) {
        document.cookie = nome + '=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/; domain=' + dominio;
      });
      document.cookie = nome + '=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
    }
  });

  function rodape() {
    if (document.getElementById('sigeia-rodape-legal')) return;
    var footer = document.createElement('footer');
    footer.id = 'sigeia-rodape-legal';
    footer.style.cssText = 'display:flex;flex-wrap:wrap;gap:8px 18px;justify-content:center;align-items:center;padding:16px;font-family:Arial,Helvetica,sans-serif;font-size:14px';
    footer.innerHTML =
      '<a href="/termos.html" style="color:inherit;font-weight:600">Termos de Servi\u00e7o e Uso</a>' +
      '<a href="/coleta-de-dados.html" style="color:inherit;font-weight:600">Declara\u00e7\u00e3o de Coleta de Dados</a>' +
      '<a href="/cookies.html" style="color:inherit;font-weight:600">Cookies</a>';
    document.body.appendChild(footer);
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', rodape);
  else rodape();
})();
