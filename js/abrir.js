/* Abre el paquete cifrado (AES-256-GCM; clave derivada con PBKDF2-SHA256). Todo ocurre en el navegador. */
(function () {
  'use strict';
  var MAGIA = 'SIGC1', f = document.getElementById('f'), msg = document.getElementById('msg'), boton = document.getElementById('abrir');
  function leeU32(b, o) { return new DataView(b.buffer, b.byteOffset + o, 4).getUint32(0); }
  async function abrir(clave) {
    var r = await fetch('data/paquete.enc', { cache: 'no-store' });
    if (!r.ok) throw new Error('falta');
    var b = new Uint8Array(await r.arrayBuffer());
    if (new TextDecoder().decode(b.subarray(0, 5)) !== MAGIA) throw new Error('formato');
    var iter = leeU32(b, 5), sal = b.subarray(9, 25), iv = b.subarray(25, 37), cif = b.subarray(37);
    var base = await crypto.subtle.importKey('raw', new TextEncoder().encode(clave.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
    var llave = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: sal, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
    var claro = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, llave, cif);
    var txt = await new Response(new Blob([claro]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
    return JSON.parse(txt);
  }
  function montar(P) {
    document.title = P.titulo;
    document.getElementById('puerta').remove();
    window.IMG = {};
    Object.keys(P.imagenes || {}).forEach(function (n) {
      var bin = atob(P.imagenes[n]), u = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
      window.IMG[n] = URL.createObjectURL(new Blob([u], { type: 'image/jpeg' }));
    });
    document.body.insertAdjacentHTML('afterbegin', P.archivos['cuerpo.html']);
    P.orden.forEach(function (n) { var s = document.createElement('script'); s.textContent = P.archivos[n]; document.body.appendChild(s); });
  }
  f.addEventListener('submit', async function (e) {
    e.preventDefault(); msg.textContent = ''; boton.disabled = true; boton.textContent = 'Abriendo…';
    try { montar(await abrir(document.getElementById('clave').value)); }
    catch (err) {
      boton.disabled = false; boton.textContent = 'Abrir';
      msg.textContent = err.message === 'falta' ? 'Todavía no hay contenido publicado.' : err.message === 'formato' ? 'El archivo publicado no tiene el formato esperado.' : 'La clave no es correcta.';
    }
  });
})();
