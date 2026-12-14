(() => {
  "use strict";

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const store = {
    get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (e) {} },
  };

  const snow = () => {
    const c = document.getElementById("snow");

    if (!c || reduced) return;

    const ctx = c.getContext("2d");

    let w = 0;

    let h = 0;

    let flakes = [];

    const resize = () => {
      w = c.width = window.innerWidth;

      h = c.height = window.innerHeight;

      const n = Math.min(220, Math.floor((w * h) / 9000));

      flakes = Array.from({ length: n }, () => ({
        x: Math.random() * w,
        y: Math.random() * h,
        r: Math.random() * 2.2 + 0.4,
        s: Math.random() * 0.6 + 0.25,
        d: Math.random() * Math.PI * 2,
      }));
    };

    let mx = 0;

    window.addEventListener("mousemove", (e) => { mx = (e.clientX / w - 0.5) * 0.8; });

    window.addEventListener("resize", resize);

    resize();

    const tick = () => {
      ctx.clearRect(0, 0, w, h);

      ctx.fillStyle = "rgba(235,248,255,.85)";

      ctx.beginPath();

      for (const f of flakes) {
        f.d += 0.01;

        f.y += f.s * (1 + f.r * 0.3);

        f.x += Math.sin(f.d) * 0.3 + mx * f.r * 0.3;

        if (f.y > h + 5) { f.y = -5; f.x = Math.random() * w; }

        if (f.x > w + 5) f.x = -5;

        if (f.x < -5) f.x = w + 5;

        ctx.moveTo(f.x, f.y);

        ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
      }

      ctx.fill();

      requestAnimationFrame(tick);
    };

    tick();
  };

  const audio = (() => {
    let ctx = null;

    let on = store.get("aurora-sound") === "1";

    const btn = document.getElementById("sound");

    const sync = () => { if (btn) btn.setAttribute("aria-pressed", on ? "true" : "false"); };

    const ensure = () => {
      if (!ctx) ctx = new (window.AudioContext || window.webkitAudioContext)();

      return ctx;
    };

    const note = (freq, start, dur, type = "sine", vol = 0.08) => {
      const a = ensure();

      const o = a.createOscillator();

      const g = a.createGain();

      o.type = type;

      o.frequency.value = freq;

      g.gain.setValueAtTime(0, a.currentTime + start);

      g.gain.linearRampToValueAtTime(vol, a.currentTime + start + 0.01);

      g.gain.exponentialRampToValueAtTime(0.0001, a.currentTime + start + dur);

      o.connect(g).connect(a.destination);

      o.start(a.currentTime + start);

      o.stop(a.currentTime + start + dur + 0.05);
    };

    const play = (name) => {
      if (!on) return;

      if (name === "success") [659, 784, 988, 1319].forEach((f, i) => note(f, i * 0.09, 0.35, "triangle"));

      if (name === "error") [180, 140].forEach((f, i) => note(f, i * 0.12, 0.2, "square", 0.04));

      if (name === "blood") [523, 659, 784, 1047, 1319].forEach((f, i) => note(f, i * 0.07, 0.5, "sawtooth", 0.04));

      if (name === "ping") note(1200, 0, 0.12, "sine", 0.03);

      if (name === "key") note(2200 + Math.random() * 400, 0, 0.02, "square", 0.008);
    };

    if (btn) {
      btn.addEventListener("click", () => {
        on = !on;

        store.set("aurora-sound", on ? "1" : "0");

        sync();

        if (on) play("success");
      });
    }

    sync();

    return { play };
  })();

  const typeOut = (el, text, speed, done) => {
    el.classList.add("typing");

    el.textContent = "";

    let i = 0;

    const step = () => {
      el.textContent = text.slice(0, i);

      if (i % 3 === 0) audio.play("key");

      i += 1;

      if (i <= text.length) setTimeout(step, speed);

      else { el.classList.remove("typing"); if (done) done(); }
    };

    step();
  };

  const typewriters = () => {
    if (reduced) return;

    document.querySelectorAll(".typewrite").forEach((el) => {
      const text = el.textContent.trim();

      el.style.minHeight = el.offsetHeight + "px";

      typeOut(el, text, 12);
    });
  };

  const boot = () => {
    const box = document.getElementById("boot");

    if (!box || store.get("aurora-boot") === "1" || reduced) return;

    const pre = document.getElementById("boot-text");

    const lines = [
      ["", "[ 0.000] pole-nord-gw kernel: liaison satellite… OK"],
      ["", "[ 0.412] montage /atelier… OK"],
      ["", "[ 0.809] synchronisation des listes de cadeaux… OK"],
      ["r", "[ 1.337] ALERTE : connexion entrante non autorisée (10.25.12.66)"],
      ["r", "[ 1.338] utilisateur 'krampus' ajouté au groupe root"],
      ["r", "[ 1.512] coffre_des_cadeaux.db -> chiffré (AES-256-CBC)"],
      ["r", "[ 1.513] lutins déconnectés : 312/312"],
      ["", "[ 2.004] canal de secours : RADIO_RODOLPHE… actif"],
      ["g", ""],
      ["g", ">>> MESSAGE DES LUTINS"],
      ["g", ">>> 5 fragments de la clé cachés dans nos fichiers."],
      ["g", ">>> Réunissez-les. Ouvrez le coffre. Sauvez Noël."],
      ["", ""],
      ["", "Appuie sur une touche pour prendre la relève…"],
    ];

    box.hidden = false;

    document.body.style.overflow = "hidden";

    let i = 0;

    let finished = false;

    const close = () => {
      if (finished) return;

      finished = true;

      store.set("aurora-boot", "1");

      box.classList.add("out");

      document.body.style.overflow = "";

      setTimeout(() => box.remove(), 700);
    };

    const next = () => {
      if (finished || i >= lines.length) return;

      const [cls, text] = lines[i];

      const span = document.createElement("span");

      if (cls) span.className = cls;

      pre.appendChild(span);

      pre.appendChild(document.createTextNode("\n"));

      i += 1;

      if (cls === "r") audio.play("ping");

      typeOut(span, text, 14, () => setTimeout(next, 120));
    };

    next();

    document.getElementById("boot-skip").addEventListener("click", close);

    window.addEventListener("keydown", close, { once: true });

    box.addEventListener("click", (e) => { if (i >= lines.length) close(); });
  };

  const countdown = () => {
    const el = document.getElementById("clock");

    const b = document.body;

    const target = b.dataset.state === "avant" ? b.dataset.start : b.dataset.state === "en_cours" ? b.dataset.end : "";

    if (!el || !target) return;

    const t = new Date(target).getTime();

    const pad = (n) => String(n).padStart(2, "0");

    const tick = () => {
      let s = Math.max(0, Math.floor((t - Date.now()) / 1000));

      if (s === 0) { setTimeout(() => location.reload(), 1500); }

      const d = Math.floor(s / 86400);

      s %= 86400;

      el.textContent = (d ? d + "j " : "") + pad(Math.floor(s / 3600)) + ":" + pad(Math.floor((s % 3600) / 60)) + ":" + pad(s % 60);

      if (s > 0 || d > 0) setTimeout(tick, 1000);
    };

    tick();
  };

  const burst = () => {
    if (reduced) return;

    const cx = window.innerWidth / 2;

    const cy = window.innerHeight / 3;

    for (let i = 0; i < 36; i += 1) {
      const f = document.createElement("span");

      f.className = "flake";

      f.textContent = ["❄", "✦", "❅", "✧"][i % 4];

      f.style.left = cx + "px";

      f.style.top = cy + "px";

      f.style.color = ["#9fe8ff", "#5effc4", "#ffd27a", "#fff"][i % 4];

      const a = (Math.PI * 2 * i) / 36;

      const r = 140 + Math.random() * 220;

      f.style.setProperty("--dx", Math.cos(a) * r + "px");

      f.style.setProperty("--dy", Math.sin(a) * r + 120 + "px");

      document.body.appendChild(f);

      setTimeout(() => f.remove(), 1500);
    }
  };

  const flashes = () => {
    const blood = document.querySelector(".flash.blood");

    const ok = document.querySelector(".flash.success, .flash.fragment");

    const err = document.querySelector(".flash.error, .flash.decoy");

    if (blood) { audio.play("blood"); burst(); }

    else if (ok) { audio.play("success"); burst(); }

    else if (err) audio.play("error");
  };

  const toast = (text, cls) => {
    const box = document.getElementById("toasts");

    if (!box) return;

    const t = document.createElement("div");

    t.className = "toast " + (cls || "");

    t.textContent = text;

    box.appendChild(t);

    setTimeout(() => t.remove(), 6200);
  };

  const live = () => {
    const feed = document.getElementById("feed");

    const board = document.getElementById("mini-board");

    let last = 0;

    let first = true;

    const line = (ev) => {
      const li = document.createElement("li");

      const t = document.createElement("span");

      t.className = "t";

      const when = new Date((ev.at || "").replace(" ", "T") + "Z");

      t.textContent = isNaN(when) ? "" : when.toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit" });

      li.appendChild(t);

      li.appendChild(document.createTextNode((ev.blood ? "🩸 " : "❄ ") + ev.team + " → " + ev.title));

      if (ev.blood) li.classList.add("blood");

      return li;
    };

    const poll = async () => {
      try {
        const r = await fetch("/api/feed?since=" + last, { headers: { Accept: "application/json" } });

        if (!r.ok) return;

        const data = await r.json();

        if (data.events.length && feed) {
          if (first) feed.textContent = "";

          for (const ev of data.events) {
            feed.prepend(line(ev));

            if (!first) {
              toast((ev.blood ? "🩸 FIRST BLOOD · " : "❄ ") + ev.team + " a cassé « " + ev.title + " »", ev.blood ? "blood" : "");

              audio.play(ev.blood ? "blood" : "ping");
            }
          }

          while (feed.children.length > 25) feed.lastChild.remove();
        }

        if (data.events.length) last = data.events[data.events.length - 1].id;

        if (board && data.ranking.length && !first) {
          board.textContent = "";

          const me = ((document.querySelector(".who") || {}).dataset || {}).team || "";

          for (const row of data.ranking) {
            const li = document.createElement("li");

            const s = document.createElement("span");

            const b = document.createElement("b");

            if (row.logo_url && row.logo_url.indexOf("/logo/") === 0) {
              const img = document.createElement("img");

              img.className = "logo";

              img.src = row.logo_url;

              img.width = 24;

              img.height = 24;

              img.alt = "";

              s.append(img, " " + row.team);
            } else {
              s.textContent = "⛄ " + row.team;
            }

            b.textContent = row.points || 0;

            if (me.trim().toLowerCase() === row.team.toLowerCase()) li.className = "me";

            li.append(s, b);

            board.appendChild(li);
          }
        }

        first = false;
      } catch (e) {}
    };

    if (!feed && !board) return;

    poll();

    setInterval(poll, 12000);
  };

  const confirms = () => {
    document.querySelectorAll("form.confirm").forEach((f) => {
      f.addEventListener("submit", (e) => { if (!window.confirm(f.dataset.confirm)) e.preventDefault(); });
    });
  };

  const egg = () => {
    console.log("%c❄ OPÉRATION AURORE ❄", "color:#5effc4;font:bold 20px monospace");

    console.log("%cUn lutin a laissé un mot : les robots du Pôle Nord sont très bavards.", "color:#ffd27a;font:13px monospace");
  };

  snow();

  boot();

  typewriters();

  countdown();

  flashes();

  live();

  confirms();

  egg();
})();
