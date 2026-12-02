document.querySelectorAll(".flash").forEach((flash) => {
  window.setTimeout(() => {
    flash.style.transition = "opacity .25s, transform .25s";
    flash.style.opacity = "0";
    flash.style.transform = "translateY(-8px)";
    window.setTimeout(() => flash.remove(), 250);
  }, 5000);
});
