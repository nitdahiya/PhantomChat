/**
 * PhantomChat — UI Helpers Module
 * Emoji picker, auto-resize, mobile sidebar, screenshot protection, panic cover
 */
const PhantomUI = (() => {
  "use strict";
  const $ = (s) => document.querySelector(s);

  const EMOJIS = [
    "😀","😂","🤣","😊","😍","🥰","😘","😎","🤩","😏",
    "😢","😭","😤","🤬","😱","🤮","🤧","😴","🥱","😇",
    "🤔","🤫","🤥","😶","🙄","😬","🤐","🥴","🤒","👻",
    "💀","☠️","👽","🤖","💩","🔥","💥","✨","🌟","💫",
    "❤️","🧡","💛","💚","💙","💜","🖤","🤍","💔","❣️",
    "👍","👎","👊","✊","🤝","👏","🙏","💪","🤞","✌️",
    "🎉","🎊","🎁","🏆","🥇","🔐","🔒","🛡️","⚡","💎",
    "📎","📸","🎵","🎶","💻","📱","⌚","🔑","💰","📧",
    "✅","❌","⭕","❗","❓","💯","🆕","🆗","🔴","🟢",
    "🕐","🕑","🕒","🕓","🕔","🕕","⏰","⏳","🌙","☀️"
  ];

  const PANIC_ARTICLES = [
    {
      title: "Harmonic oscillator",
      paragraphs: [
        "In classical mechanics, a harmonic oscillator is a system that, when displaced from its equilibrium position, experiences a restoring force F proportional to the displacement x, as described by Hooke's law.",
        "If F is the only force acting on the system, the system is called a simple harmonic oscillator, and it undergoes simple harmonic motion: sinusoidal oscillations about the equilibrium point, with a constant amplitude and a constant frequency that does not depend on the amplitude.",
        "Mechanical examples include pendulums with small angles of displacement, acoustic resonators, and masses connected to linear springs. Equivalent systems occur in electrical engineering such as RLC circuits."
      ]
    },
    {
      title: "Photosynthesis",
      paragraphs: [
        "Photosynthesis is a biological process used by plants, algae, and certain bacteria to harness energy from sunlight and turn it into chemical energy stored in carbohydrate molecules.",
        "Most photosynthetic organisms are photoautotrophs, meaning they synthesize food directly from carbon dioxide and water using energy from light, releasing oxygen as a byproduct.",
        "Photosynthesis is largely responsible for producing and maintaining the oxygen content of the Earth's atmosphere, and supplies most of the biological energy necessary for complex life."
      ]
    },
    {
      title: "Plate tectonics",
      paragraphs: [
        "Plate tectonics is the scientific theory that Earth's outer shell is divided into several large rigid plates that glide over the planet's rocky mantle above the core.",
        "The lithosphere, which is the rigid outermost shell of a planet, is broken into seven or eight major plates and many minor plates whose relative motion determines the type of boundary: convergent, divergent, or transform.",
        "Earthquakes, volcanic activity, mountain-building, and oceanic trench formation occur primarily along these plate boundaries."
      ]
    },
    {
      title: "Fourier transform",
      paragraphs: [
        "In mathematics, the Fourier transform is an integral transform that converts a function of time or space into a function of temporal or spatial frequency.",
        "The transform decomposes waveforms into sinusoidal components, providing a frequency-domain representation widely used across signal processing, acoustics, optics, and partial differential equations.",
        "Fast algorithms such as the Fast Fourier Transform (FFT) compute discrete transforms in O(N log N) operations, enabling modern digital communications and spectral analysis."
      ]
    }
  ];

  let panicArticleIndex = 0;

  function initEmojiPicker() {
    const picker = $("#emoji-picker");
    const btn = $("#emoji-btn");
    const input = $("#message-input");
    if (!picker || !btn) return;

    EMOJIS.forEach((e) => {
      const b = document.createElement("button");
      b.className = "emoji-item";
      b.textContent = e;
      b.type = "button";
      b.addEventListener("click", () => {
        if (input) {
          input.value += e;
          input.focus();
          autoResize(input);
        }
        picker.classList.add("hidden");
      });
      picker.appendChild(b);
    });

    btn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      picker.classList.toggle("hidden");
    });

    document.addEventListener("click", (ev) => {
      if (!picker.contains(ev.target) && ev.target !== btn) {
        picker.classList.add("hidden");
      }
    });
  }

  function autoResize(textarea) {
    if (!textarea) return;
    if (!textarea.value) {
      textarea.style.height = "";
      return;
    }
    textarea.style.height = "auto";
    textarea.style.height = Math.min(textarea.scrollHeight, 120) + "px";
  }

  function initAutoResize() {
    const input = $("#message-input");
    if (input) input.addEventListener("input", () => autoResize(input));
  }

  function initMobileSidebar() {
    const sidebar = $("#sidebar");
    const toggle = $("#sidebar-toggle");
    const overlay = $("#sidebar-overlay");
    const back = $("#mobile-back-btn");

    const open = () => {
      sidebar?.classList.add("open");
      overlay?.classList.add("open");
    };
    const close = () => {
      sidebar?.classList.remove("open");
      overlay?.classList.remove("open");
    };

    toggle?.addEventListener("click", open);
    overlay?.addEventListener("click", close);
    back?.addEventListener("click", open);

    return { openSidebar: open, closeSidebar: close };
  }

  function initScreenshotProtection() {
    document.addEventListener("keyup", (e) => {
      if (e.key === "PrintScreen") {
        navigator.clipboard?.writeText("⚠️ Screenshot blocked by PhantomChat").catch(() => {});
        document.body.style.filter = "brightness(0)";
        setTimeout(() => {
          document.body.style.filter = "";
        }, 500);
      }
    });

    document.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "p") {
        e.preventDefault();
      }
    });

    document.addEventListener("contextmenu", (e) => {
      if (!e.target.matches("input,textarea")) e.preventDefault();
    });

    document.addEventListener("visibilitychange", () => {
      const area = $("#messages-area");
      if (area) area.style.filter = document.hidden ? "blur(20px)" : "";
    });
  }

  function renderPanicArticle(index) {
    const article = PANIC_ARTICLES[index % PANIC_ARTICLES.length];
    const titleEl = $("#panic-article-title");
    const bodyEl = $("#panic-article-body");
    if (titleEl) titleEl.textContent = article.title;
    if (bodyEl) {
      bodyEl.innerHTML = article.paragraphs
        .map((p) => `<p>${p}</p>`)
        .join("");
    }
  }

  function initPanicButton() {
    renderPanicArticle(panicArticleIndex);
    $("#panic-random-btn")?.addEventListener("click", () => {
      panicArticleIndex = (panicArticleIndex + 1) % PANIC_ARTICLES.length;
      renderPanicArticle(panicArticleIndex);
    });

    let lastEsc = 0;
    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        // Close lightbox on single Escape if open
        const lb = $("#image-lightbox");
        if (lb && !lb.classList.contains("hidden")) {
          lb.classList.add("hidden");
          lastEsc = 0;
          return;
        }
        const now = Date.now();
        if (now - lastEsc < 700) {
          togglePanic();
          lastEsc = 0;
        } else {
          lastEsc = now;
        }
      }
    });
  }

  function togglePanic() {
    const cover = $("#panic-cover");
    if (!cover) return;
    const isHidden = cover.classList.contains("hidden");
    if (isHidden) {
      panicArticleIndex = Math.floor(Math.random() * PANIC_ARTICLES.length);
      renderPanicArticle(panicArticleIndex);
      cover.classList.remove("hidden");
      cover.setAttribute("aria-hidden", "false");
      document.title = `${PANIC_ARTICLES[panicArticleIndex].title} - Wikipedia`;
    } else {
      cover.classList.add("hidden");
      cover.setAttribute("aria-hidden", "true");
      document.title = "PhantomChat";
    }
  }

  function initLightbox() {
    $("#lightbox-close")?.addEventListener("click", () =>
      $("#image-lightbox")?.classList.add("hidden")
    );
    $("#image-lightbox")?.addEventListener("click", (e) => {
      if (e.target.id === "image-lightbox") {
        $("#image-lightbox")?.classList.add("hidden");
      }
    });
  }

  function openLightbox(src) {
    const lb = $("#image-lightbox");
    const img = $("#lightbox-image");
    if (lb && img) {
      img.src = src;
      lb.classList.remove("hidden");
    }
  }

  return {
    initEmojiPicker,
    initAutoResize,
    initMobileSidebar,
    initScreenshotProtection,
    initPanicButton,
    initLightbox,
    openLightbox,
    autoResize,
    togglePanic,
  };
})();
