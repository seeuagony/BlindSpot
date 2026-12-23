/* ASCII eye for the Blindspot panel.
   Based on asciieye (https://github.com/excepterr/asciieye), WebGL port.
   MIT License, Copyright (c) 2026 excepterr. The above copyright notice and
   the MIT permission notice apply to the portions taken from that project:
   Permission is hereby granted, free of charge, to any person obtaining a copy of this
   software and associated documentation files (the "Software"), to deal in the Software
   without restriction, including without limitation the rights to use, copy, modify, merge,
   publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
   to whom the Software is furnished to do so, subject to the following conditions: The above
   copyright notice and this permission notice shall be included in all copies or substantial
   portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
   Changes: two-pass rendering (eye colour once per glyph cell), keyhole seal, edge fade, states. */
(function () {
  'use strict';
  var RAMP = " .,:;!/|\\~+-=?*#%@MW&8$";
  var VS = 'attribute vec2 pos;void main(){gl_Position=vec4(pos,0.,1.);}';
  var FA = [
    'precision highp float;',
    'uniform vec2 uGrid;uniform float uAspect,uTime,uYaw,uPitch,uPupil,uLid,uThreat,uGlitch,uScale;uniform vec2 uOff;',
    'uniform sampler2D uSeal;',
    'float ss(float a,float b,float x){float t=clamp((x-a)/(b-a+1e-8),0.,1.);return t*t*(3.-2.*t);}',
    'float hn(float x,float y,float s){float n=sin(x*2.3+y*3.1+s)*.45+cos(x*5.7-y*4.9+s*1.6)*.30+sin(x*13.1+y*11.7-s*2.1)*.15+cos(x*27.3-y*23.9+s*.7)*.10;return .5+.5*n;}',
    'vec3 tx(vec2 q){q=clamp(q,0.,1.);vec2 d=q-.5;float rad=length(d),ang=atan(d.y,d.x);',
    ' float n1=hn(q.x*6.5,q.y*6.5,1.3),n2=hn(q.x*14.,q.y*14.,3.7),n3=hn(q.x*29.,q.y*29.,7.1),fbm=.52*n1+.32*n2+.16*n3;',
    ' float rays=.48*pow(abs(sin(ang*8.+n1*1.4)),3.)+.36*pow(abs(cos(ang*15.-rad*18.)),4.)+.28*pow(abs(sin(ang*27.+sin(rad*22.)*1.8)),2.);',
    ' float ip=clamp(.28+.52*fbm+.42*rays-.38*exp(-((rad-.17)*(rad-.17))/.008),0.,1.);',
    ' vec3 ir=clamp(vec3(.42+.58*ip,(ip-.24)*1.05,(ip-.22)*1.08),0.,1.);',
    ' float ch=exp(-(((q.x-.26)*(q.x-.26))/.08+((q.y-.78)*(q.y-.78))/.06))*.42,br=exp(-(((q.x-.72)*(q.x-.72))/.10+((q.y-.22)*(q.y-.22))/.05))*.24;',
    ' float sv=clamp(fbm*.88+ch+br-.16,0.,1.);vec3 sk=clamp(vec3(sv*1.12,(sv-.28)*1.25,(sv-.26)*1.25),0.,1.);',
    ' float m=ss(.38,.30,rad);return ir*m+sk*(1.-m);}',
    'vec3 eyeAt(vec2 s){',
    ' vec3 IR=vec3(1.,.10,.15),ENV=vec3(1.,.13,.17);vec2 p=(s-uOff)/uScale;float ax=p.x*uAspect,ay=p.y,rs=1.18,r2=ax*ax+ay*ay;',
    ' float nz=sqrt(max(0.,rs*rs-r2))/rs,nx=ax/rs,ny=ay/rs,cy=cos(-uYaw),sy=sin(-uYaw),cp=cos(uPitch),sp=sin(uPitch);',
    ' float x1=nx*cy+nz*sy,z1=-nx*sy+nz*cy,y2=ny*cp-z1*sp,z2=ny*sp+z1*cp,pr=.54/max(.35,z2+.5);',
    ' float du=x1*pr,dv=y2*pr,u=.5+du,v=.5+dv,rad=length(vec2(du,dv)),ang=atan(dv,du),outer=.34,pR=.135*uPupil;',
    ' float warp=ss(outer,.06,rad),rw=rad<outer?rad*(1.+warp*(1./max(.48,uPupil)-1.)*.52):rad;',
    ' vec3 t=tx(vec2(.5+cos(ang)*rw,.5+sin(ang)*rw));float rl=.30*t.r+.59*t.g+.11*t.b;',
    ' float veins=pow(abs(sin(ang*14.+sin(rad*22.)*2.2)),9.)*ss(outer,outer+.20,rad),spl=hn(u*22.,v*22.,3.1);',
    ' bool scr=abs(sin(v*95.+cos(u*12.)))>.96&&spl>.62;float sh=clamp(.95-(rad-outer)*1.15-.18*(1.-nz),.22,1.);',
    ' vec3 scl;if(spl>.87||scr)scl=vec3(.02);else{float vw=clamp(veins,0.,1.);scl=sh*(1.-vw+vw*vec3(1.,.12,.10))*vec3(.96,.93,.90);}',
    ' float base=pow(abs(sin(ang*7.+.35)),10.)*.85+pow(abs(cos(ang*13.-.8)),14.)*.70+pow(abs(sin(ang*23.+rad*18.)),6.)*.45;',
    ' float rim=exp(-((rad-(outer-.055))*(rad-(outer-.055)))/.0022)*(.45+.85*hn(ang*4.5,rad*20.,1.7));',
    ' float iw=clamp(base*.62+(rl>.60?.55:0.)+rim*.62,0.,1.),fib=.42+.58*abs(sin(ang*28.+sin(rad*25.)*1.6));',
    ' float ic=clamp((.52+.55*t.r+.38*fib)*(1.+.45*uThreat),0.,1.);vec3 irv=clamp(max(ic*IR,iw*iw*vec3(1.,.88,.86)),0.,1.);',
    ' if(rad>=outer-.032&&rad<outer+.014)irv*=.20;',
    ' float g1=exp(-((ax+.18-uYaw*.45)*(ax+.18-uYaw*.45)+(ay+.16-uPitch*.45)*(ay+.16-uPitch*.45))/.0055);',
    ' float g2=.85*exp(-((ax-.24-uYaw*.35)*(ax-.24-uYaw*.35)+(ay-.12-uPitch*.35)*(ay-.12-uPitch*.35))/.0025);',
    ' vec3 eye=rad>=outer?scl:(rad<pR?vec3(.01):irv);eye=clamp(eye+clamp(g1+g2,0.,1.)*.98,0.,1.);',
    ' vec2 q=vec2(du,dv)/.25+.5;if(q.x>0.&&q.x<1.&&q.y>0.&&q.y<1.){float m=texture2D(uSeal,q).a*(.84+.14*sin(uTime*1.7));eye=mix(eye,vec3(1.,.90,.90),m);}',
    ' float tx_=ax*.97+ay*.20,ty=-ax*.20+ay*.97,sf=uPitch*.32,arch=pow(clamp(1.-pow(tx_/1.46,2.),0.,1.),.70);',
    ' float uy=-uLid*.92*arch+sf*.62,ly=uLid*.80*arch+sf*.34;bool inside=ty>uy&&ty<ly&&abs(tx_)<1.46;',
    ' float sw=ss(0.,.14,ty-uy)*ss(0.,.06,ly-ty);eye*=vec3(.28+.72*sw,.16+.84*sw,.16+.84*sw);',
    ' vec3 sr=tx(vec2(.5+ax*.34,.5+ay*.45+(.72-uLid)*.22*sign(ty-(uy+ly)*.5)));',
    ' float lum=clamp(.35*sr.r+.50*sr.g+.35*hn(ax*7.,ay*8.,2.4),0.,1.);vec3 skin=vec3(.03,.02,.02);',
    ' if(lum>.62)skin=vec3(.92,.88,.90)*(.5+.5*ENV);else if(lum>.22)skin=clamp(lum*1.25*(1.+.2*uThreat),.25,.98)*ENV;',
    ' float lu=sin(tx_*24.+sin(ty*15.)*2.1)+.6*cos(tx_*43.-ty*10.),ll=sin(tx_*20.-cos(ty*13.)*1.8)+.55*cos(tx_*39.+ty*9.);',
    ' bool mu=ty<=uy+.05&&ty>uy-.40&&abs(tx_)<1.42&&lu>(.28+(uy-ty)*1.9),ml=ty>=ly-.04&&ty<ly+.32&&abs(tx_)<1.40&&ll>(.38+(ty-ly)*2.2);',
    ' bool rl2=abs(ty-uy)<.048||abs(ty-ly)<.036;vec3 o=inside?eye:skin*exp(-max(0.,length(vec2(ax*.62,ay))-.70)*2.6);',
    ' if((mu||ml||rl2)&&abs(tx_)<1.46)o=vec3(.02,.01,.01);return clamp(o,0.,1.);}',
    'void main(){vec2 c=floor(gl_FragCoord.xy);float gs=floor(uTime*48.),sf=0.,bo=0.;',
    ' float r1=fract(sin(c.y*12.9898+gs*78.233)*43758.5453),r2=fract(sin(c.y*93.9898+gs*27.133)*24634.6345);',
    ' if(uGlitch>.05&&r2<(6.+uGlitch*16.)/uGrid.y){sf=floor((r1*2.-1.)*16.);if(mod(c.y,3.)<.5)bo=.5*uGlitch;}',
    ' vec2 s=vec2(2.*(c.x+sf+.5)/uGrid.x-1.,1.-2.*(c.y+.5)/uGrid.y);vec3 col=eyeAt(s);',
    ' if(uGlitch>.05)col.r=clamp(eyeAt(s-vec2(6./uGrid.x,0.)).r+bo,0.,1.);',
    ' vec2 e=abs(vec2(2.*(c.x+.5)/uGrid.x-1.,s.y));float f=(1.-ss(.72,1.,e.x))*(1.-ss(.70,1.,e.y));',
    ' col.gb=min(col.gb,vec2(col.r));float gr=(hn(c.x,c.y,7.7)-.5)*.12;col*=f;float d=clamp(max(col.r,max(col.g,col.b))+gr*f,0.,1.);',
    ' gl_FragColor=vec4(col,d);}'
  ].join('\n');
  var FB = [
    'precision highp float;uniform vec2 uCell,uGrid;uniform sampler2D uEye,uAtlas;uniform float uDim;',
    'void main(){vec2 f=gl_FragCoord.xy/uCell,c=floor(f),q=fract(f);vec4 e=texture2D(uEye,(c+.5)/uGrid);',
    ' if(e.a<.10||c.x>=uGrid.x||c.y>=uGrid.y){gl_FragColor=vec4(0.);return;}',
    ' float i=floor(clamp(e.a*22.,0.,22.));vec2 t=vec2(mod(i,8.),floor(i/8.));',
    ' float k=texture2D(uAtlas,(t+q)/vec2(8.,3.)).a;gl_FragColor=vec4(e.rgb*k*uDim,k);}'
  ].join('\n');

  function program(gl, vs, fs) {
    var p = gl.createProgram();
    [[gl.VERTEX_SHADER, vs], [gl.FRAGMENT_SHADER, fs]].forEach(function (x) {
      var s = gl.createShader(x[0]); gl.shaderSource(s, x[1]); gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) console.error(gl.getShaderInfoLog(s));
      gl.attachShader(p, s);
    });
    gl.bindAttribLocation(p, 0, 'pos'); gl.linkProgram(p);
    var cache = {};
    return { p: p, u: function (n) { return n in cache ? cache[n] : (cache[n] = gl.getUniformLocation(p, n)); } };
  }

  /* opts: scale, x, y (centre, -1..1), cell (css px), fps */
  function mount(canvas, opts) {
    opts = opts || {}; var base = opts, O = opts;
    var gl = canvas.getContext('webgl', { antialias: false, alpha: true, preserveDrawingBuffer: true });
    if (!gl) return { set: function () {}, blink: function () {}, alarm: function () {}, destroy: function () {} };
    var A = program(gl, VS, FA), B = program(gl, VS, FB);
    var vb = gl.createBuffer(); gl.bindBuffer(gl.ARRAY_BUFFER, vb);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]), gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0); gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 0, 0);
    function tex(filter) {
      var t = gl.createTexture(); gl.bindTexture(gl.TEXTURE_2D, t);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, filter); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, filter);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE); gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      return t;
    }
    var atlas = tex(gl.LINEAR), seal = tex(gl.LINEAR), eye = tex(gl.NEAREST), fbo = gl.createFramebuffer();
    (function () { // keyhole in the pupil
      var c = document.createElement('canvas'); c.width = c.height = 128; var x = c.getContext('2d');
      x.fillStyle = '#fff'; x.beginPath(); x.arc(64, 46, 21, 0, 7); x.fill();
      x.beginPath(); x.moveTo(56, 56); x.lineTo(72, 56); x.lineTo(84, 104); x.lineTo(44, 104); x.closePath(); x.fill();
      gl.bindTexture(gl.TEXTURE_2D, seal); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, c);
    })();

    var cw, ch, cols, rows, dead = false, W = 0, H = 0;
    function resize() {
      var r = Math.min(2, window.devicePixelRatio || 1), w = canvas.clientWidth, h = canvas.clientHeight;
      if (!w || !h || (w === W && h === H)) return; W = w; H = h; O = w < 760 && base.small || base;
      canvas.width = Math.round(w * r); canvas.height = Math.round(h * r);
      cw = Math.round((O.cell || 6) * r); ch = Math.round(cw * 1.667);
      cols = Math.ceil(canvas.width / cw); rows = Math.ceil(canvas.height / ch);
      gl.bindTexture(gl.TEXTURE_2D, eye);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, cols, rows, 0, gl.RGBA, gl.UNSIGNED_BYTE, null);
      gl.bindFramebuffer(gl.FRAMEBUFFER, fbo);
      gl.framebufferTexture2D(gl.FRAMEBUFFER, gl.COLOR_ATTACHMENT0, gl.TEXTURE_2D, eye, 0);
      var c = document.createElement('canvas'), k = 3; c.width = cw * k * 8; c.height = ch * k * 3;
      var x = c.getContext('2d'); x.fillStyle = '#fff'; x.textAlign = 'center'; x.textBaseline = 'middle';
      x.font = '600 ' + Math.round(ch * k * 0.86) + 'px "JetBrains Mono","DejaVu Sans Mono",Menlo,Consolas,monospace';
      for (var i = 0; i < RAMP.length; i++) {
        x.save(); x.translate((i % 8 + 0.5) * cw * k, (Math.floor(i / 8) + 0.5) * ch * k); x.scale(1, -1); x.fillText(RAMP[i], 0, 0); x.restore();
      }
      gl.bindTexture(gl.TEXTURE_2D, atlas); gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, c);
    }

    var S = { shut: 0, threat: 0 }, shut = 0, thr = 0, yaw = 0, pit = 0, vy = 0, vp = 0, pup = 1, lid = .72, mx = 0, my = 0, near = 0;
    var blink = -1, next = 2.6, click = 0, glitch = 0, T = 0;
    function step(dt) {
      T += dt; shut += (S.shut - shut) * Math.min(1, dt * 9); thr += (S.threat - thr) * Math.min(1, dt * 4);
      var sx = .014 * Math.sin(T * 7.3) + .008 * Math.cos(T * 17.1), sy = .010 * Math.cos(T * 6.1) + .006 * Math.sin(T * 14.9);
      vy += ((mx * .56 + sx - yaw) * 78 - vy * 14.5) * dt; vp += ((my * .44 + sy - pit) * 78 - vp * 14.5) * dt; yaw += vy * dt; pit += vp * dt;
      click = Math.max(0, click - dt * 2.2); glitch = Math.max(0, glitch - dt * 2.2);
      pup += (Math.max(.45, .98 - .40 * near - .25 * click - .35 * thr) - pup) * Math.min(1, dt * 11);
      if (T > next && blink < 0) { blink = 0; next = T + 3.4 + Math.random() * 2.8; }
      var b = 0; if (blink >= 0) { blink += dt; if (blink < .24) b = Math.sin(blink / .24 * Math.PI); else blink = -1; }
      lid = Math.max(.02, Math.min(.95, (.72 + .14 * thr - .14 * click) * (1 - b) * (1 - shut)));
    }
    function draw() {
      if (!cols) return;
      var a = A.u;
      gl.disable(gl.BLEND); gl.bindBuffer(gl.ARRAY_BUFFER, vb);
      gl.useProgram(A.p); gl.bindFramebuffer(gl.FRAMEBUFFER, fbo); gl.viewport(0, 0, cols, rows);
      gl.uniform2f(a('uGrid'), cols, rows); gl.uniform1f(a('uAspect'), cols * cw / (rows * ch) * 1.1);
      gl.uniform1f(a('uTime'), T); gl.uniform1f(a('uYaw'), yaw); gl.uniform1f(a('uPitch'), pit); gl.uniform1f(a('uPupil'), pup);
      gl.uniform1f(a('uLid'), lid); gl.uniform1f(a('uThreat'), Math.max(thr, click * .9, near * .5)); gl.uniform1f(a('uGlitch'), glitch);
      gl.uniform1f(a('uScale'), O.scale || .7); gl.uniform2f(a('uOff'), O.x || 0, O.y || 0);
      gl.activeTexture(gl.TEXTURE0); gl.bindTexture(gl.TEXTURE_2D, seal); gl.uniform1i(a('uSeal'), 0);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
      gl.useProgram(B.p); gl.bindFramebuffer(gl.FRAMEBUFFER, null); gl.viewport(0, 0, canvas.width, canvas.height);
      gl.uniform2f(B.u('uCell'), cw, ch); gl.uniform1f(B.u('uDim'), O.dim || 1); gl.uniform2f(B.u('uGrid'), cols, rows);
      gl.bindTexture(gl.TEXTURE_2D, eye); gl.uniform1i(B.u('uEye'), 0);
      gl.activeTexture(gl.TEXTURE1); gl.bindTexture(gl.TEXTURE_2D, atlas); gl.uniform1i(B.u('uAtlas'), 1); gl.activeTexture(gl.TEXTURE0);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
    }
    var mq = window.matchMedia('(prefers-reduced-motion: reduce)'), seen = true, last = 0, raf = 0;
    function still() { next = T + 1e9; blink = -1; glitch = 0; for (var i = 0; i < 90; i++) step(.03); draw(); }
    function tick(now) {
      raf = 0; if (dead || mq.matches) return; raf = requestAnimationFrame(tick);
      if (!seen || document.hidden) { last = now; return; }
      if (now - last < 1000 / (opts.fps || 30) - 3) return;
      step(Math.min(.05, Math.max(.001, (now - last) / 1000))); last = now; draw();
    }
    function start() { if (mq.matches) still(); else { next = T + 2.6; if (!raf) raf = requestAnimationFrame(tick); } }
    function move(e) {
      var r = canvas.getBoundingClientRect(), k = r.width / (canvas.clientWidth || 1) || 1;
      var cx = r.left + r.width * (.5 + (O.x || 0) / 2), cy = r.top + r.height * (.5 + (O.y || 0) / 2);
      mx = Math.max(-1, Math.min(1, (e.clientX - cx) / (620 * k))); my = Math.max(-1, Math.min(1, (e.clientY - cy) / (420 * k)));
      near = Math.max(0, 1 - Math.hypot(mx, my) / .6);
    }
    var ro = new ResizeObserver(function () { resize(); draw(); }); ro.observe(canvas);
    var io = new IntersectionObserver(function (x) { seen = x[0].isIntersecting; }); io.observe(canvas);
    window.addEventListener('pointermove', move, { passive: true }); mq.addEventListener('change', start);
    resize(); for (var i = 0; i < 40; i++) step(.03); draw(); start();
    var api = {
      set: function (s) { for (var k in s) S[k] = s[k]; if (mq.matches) still(); },
      blink: function () { blink = 0; click = 1; },
      alarm: function () { glitch = 1; click = 1; },
      destroy: function () {
        dead = true; cancelAnimationFrame(raf); ro.disconnect(); io.disconnect();
        window.removeEventListener('pointermove', move); mq.removeEventListener('change', start);
        var x = gl.getExtension('WEBGL_lose_context'); if (x) x.loseContext();
      }
    };
    return api;
  }
  window.BSEye = { mount: mount };
})();
