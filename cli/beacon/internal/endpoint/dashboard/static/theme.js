// Loaded in <head> so a saved theme is applied before first paint; app.js
// renders the toggle and writes the same key.
{
  const saved = localStorage.getItem("beacon.dashboard.theme");
  if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
}
