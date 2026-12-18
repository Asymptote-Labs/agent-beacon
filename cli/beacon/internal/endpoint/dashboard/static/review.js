// Bulk changes always apply to explicit IDs, never to a whole search result.
(() => {
  const form = document.querySelector("#bulk-review");
  if (!form) return;
  const all = document.querySelector("#select-findings");
  const items = Array.from(document.querySelectorAll('input[form="bulk-review"][name="id"]'));
  const count = document.querySelector("#selected-count");
  const update = () => {
    const selected = items.filter(item => item.checked).length;
    all.checked = selected === items.length;
    all.indeterminate = selected > 0 && !all.checked;
    count.textContent = selected + " selected";
    form.hidden = selected === 0;
  };
  document.querySelector("#select-page").hidden = false;
  all.addEventListener("change", () => {
    for (const item of items) item.checked = all.checked;
    update();
  });
  for (const item of items) item.addEventListener("change", update);
  window.addEventListener("pageshow", update);
  update();
})();
